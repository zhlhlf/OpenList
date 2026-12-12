package _189pc

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/OpenListTeam/OpenList/v4/drivers/base"
	"github.com/OpenListTeam/OpenList/v4/internal/driver"
	"github.com/OpenListTeam/OpenList/v4/internal/errs"
	"github.com/OpenListTeam/OpenList/v4/internal/model"
	"github.com/OpenListTeam/OpenList/v4/pkg/utils"
	"github.com/go-resty/resty/v2"
	"github.com/google/uuid"
)

type Cloud189PC struct {
	model.Storage
	Addition

	identity string

	client *resty.Client

	loginParam *LoginParam
	tokenInfo  *AppSessionResp
	casClient  *Cloud189PC
	loggingIn  bool

	uploadThread int

	familyTransferFolder    *Cloud189Folder
	cleanFamilyTransferFile func()
	casRootFolder           model.Obj
	casDirMu                sync.Mutex

	storageConfig driver.Config
	ref           *Cloud189PC
}

func (y *Cloud189PC) Config() driver.Config {
	if y.storageConfig.Name == "" {
		y.storageConfig = config
	}
	return y.storageConfig
}

func (y *Cloud189PC) GetAddition() driver.Additional {
	return &y.Addition
}

func (y *Cloud189PC) Init(ctx context.Context) (err error) {
	y.storageConfig = config
	//不覆盖上传
	y.storageConfig.NoOverwriteUpload = true

	// 处理个人云和家庭云参数
	if y.isFamily() && y.RootFolderID == "-11" {
		y.RootFolderID = ""
	}
	if !y.isFamily() && y.RootFolderID == "" {
		y.RootFolderID = "-11"
	}

	// 限制上传线程数
	y.uploadThread, _ = strconv.Atoi(y.UploadThread)
	if y.uploadThread < 1 || y.uploadThread > 32 {
		y.uploadThread, y.UploadThread = 3, "3"
	}

	if y.ref == nil {
		// 初始化请求客户端
		if y.client == nil {
			y.client = base.NewRestyClient().SetHeaders(map[string]string{
				"Accept":  "application/json;charset=UTF-8",
				"Referer": WEB_URL,
			})
		}
		if y.AccessToken != "" {
			err = y.useAccessTokenAndInit(y.AccessToken)
			if err != nil {
				if y.Username == "" || y.Password == "" {
					utils.Log.Warnf("[189pc] accessToken 刷新失败(%v)，且未配置用户名/密码，无法自动重登", err)
				} else {
					utils.Log.Warnf("[189pc] accessToken 刷新失败(%v)，改用账号密码重新登录", err)
				}
			}
			if err != nil && y.Username != "" && y.Password != "" {
				refreshErr := err
				if loginErr := y.login(); loginErr != nil {
					err = fmt.Errorf("刷新会话失败(%v)，账密重新登录也失败: %w", refreshErr, loginErr)
				} else {
					err = nil
				}
			}
		} else {
			identity := utils.GetMD5EncodeStr(y.Username + y.Password)
			if !y.isLogin() || y.identity != identity {
				y.identity = identity
				if err = y.login(); err != nil {
					return
				}
			}
		}
		if err != nil {
			return err
		}
	}

	// CAS 数据账号：真实数据走它上传/恢复，主账号只存 .bin 占位
	if y.ref == nil && y.EnableCAS && strings.TrimSpace(y.CASAccessToken) != "" && strings.TrimSpace(y.CASAccessToken) != y.AccessToken {
		if err := y.initCASClient(); err != nil {
			utils.Log.Warnf("[189pc] CAS 数据账号初始化失败(%v)，回落到主账号", err)
		}
	}

	// 处理家庭云ID（CAS 数据账号模式下主号不需要家庭云，除非显式开了家庭转存）
	if y.FamilyID == "" && !(y.EnableCAS && y.casClient != nil && !y.FamilyTransfer) {
		if y.FamilyID, err = y.getFamilyID(); err != nil {
			return err
		}
	}

	// 创建中转文件夹（CAS 数据账号模式下主号只写占位，不需要家庭中转）
	if y.FamilyTransfer || (y.EnableCAS && y.casClient == nil) {
		if err := y.createFamilyTransferFolder(); err != nil {
			return err
		}
	}

	// 清理转存文件节流
	y.cleanFamilyTransferFile = utils.NewThrottle2(time.Minute, func() {
		if err := y.cleanFamilyTransfer(context.TODO()); err != nil {
			utils.Log.Errorf("cleanFamilyTransferFolderError:%s", err)
		}
	})
	return
}

func (d *Cloud189PC) InitReference(storage driver.Driver) error {
	refStorage, ok := storage.(*Cloud189PC)
	if ok {
		d.ref = refStorage
		return nil
	}
	return errs.NotSupport
}

func (y *Cloud189PC) Drop(ctx context.Context) error {
	y.ref = nil
	return nil
}

func (y *Cloud189PC) List(ctx context.Context, dir model.Obj, args model.ListArgs) ([]model.Obj, error) {
	objs, err := y.getFiles(ctx, dir.GetID(), y.isFamily())
	if err != nil {
		return nil, err
	}
	return y.decorateCASObjects(objs), nil
}

func (y *Cloud189PC) Link(ctx context.Context, file model.Obj, args model.LinkArgs) (*model.Link, error) {
	if y.EnableCAS {
		if obj, ok := file.(*casObject); ok {
			return y.linkCAS(ctx, obj, args)
		}
	}
	var downloadUrl struct {
		URL string `json:"fileDownloadUrl"`
	}

	isFamily := y.isFamily()
	fullUrl := API_URL
	if isFamily {
		fullUrl += "/family/file"
	}
	fullUrl += "/getFileDownloadUrl.action"

	_, err := y.get(fullUrl, func(r *resty.Request) {
		r.SetContext(ctx)
		r.SetQueryParam("fileId", file.GetID())
		if isFamily {
			r.SetQueryParams(map[string]string{
				"familyId": y.FamilyID,
			})
		} else {
			r.SetQueryParams(map[string]string{
				"dt":   "3",
				"flag": "1",
			})
		}
	}, &downloadUrl, isFamily)
	if err != nil {
		return nil, err
	}

	// 重定向获取真实链接
	downloadUrl.URL = strings.Replace(strings.ReplaceAll(downloadUrl.URL, "&amp;", "&"), "http://", "https://", 1)
	res, err := base.NoRedirectClient.R().SetContext(ctx).SetDoNotParseResponse(true).Get(downloadUrl.URL)
	if err != nil {
		return nil, err
	}
	defer res.RawBody().Close()
	if res.StatusCode() == 302 {
		downloadUrl.URL = res.Header().Get("location")
	}
	like := &model.Link{
		URL: downloadUrl.URL,
		Header: http.Header{
			"User-Agent": []string{base.UserAgent},
		},
	}
	/*
		// 获取链接有效时常
		strs := regexp.MustCompile(`(?i)expire[^=]*=([0-9]*)`).FindStringSubmatch(downloadUrl.URL)
		if len(strs) == 2 {
			timestamp, err := strconv.ParseInt(strs[1], 10, 64)
			if err == nil {
				expired := time.Duration(timestamp-time.Now().Unix()) * time.Second
				like.Expiration = &expired
			}
		}
	*/
	return like, nil
}

func (y *Cloud189PC) MakeDir(ctx context.Context, parentDir model.Obj, dirName string) (model.Obj, error) {
	isFamily := y.isFamily()
	fullUrl := API_URL
	if isFamily {
		fullUrl += "/family/file"
	}
	fullUrl += "/createFolder.action"

	var newFolder Cloud189Folder
	_, err := y.post(fullUrl, func(req *resty.Request) {
		req.SetContext(ctx)
		req.SetQueryParams(map[string]string{
			"folderName":   dirName,
			"relativePath": "",
		})
		if isFamily {
			req.SetQueryParams(map[string]string{
				"familyId": y.FamilyID,
				"parentId": parentDir.GetID(),
			})
		} else {
			req.SetQueryParams(map[string]string{
				"parentFolderId": parentDir.GetID(),
			})
		}
	}, &newFolder, isFamily)
	if err != nil {
		return nil, err
	}
	return &newFolder, nil
}

func (y *Cloud189PC) Move(ctx context.Context, srcObj, dstDir model.Obj) (model.Obj, error) {
	isFamily := y.isFamily()
	other := map[string]string{"targetFileName": dstDir.GetName()}

	resp, err := y.CreateBatchTask("MOVE", IF(isFamily, y.FamilyID, ""), dstDir.GetID(), other, BatchTaskInfo{
		FileId:   srcObj.GetID(),
		FileName: srcObj.GetName(),
		IsFolder: BoolToNumber(srcObj.IsDir()),
	})
	if err != nil {
		return nil, err
	}
	if err = y.WaitBatchTask("MOVE", resp.TaskID, time.Millisecond*400); err != nil {
		return nil, err
	}
	return srcObj, nil
}

func (y *Cloud189PC) Rename(ctx context.Context, srcObj model.Obj, newName string) (model.Obj, error) {
	isFamily := y.isFamily()
	fullUrl := API_URL
	if isFamily {
		fullUrl += "/family/file"
	}

	var formData map[string]string
	var newObj model.Obj
	switch f := srcObj.(type) {
	case *Cloud189File:
		fullUrl += "/renameFile.action"
		formData = map[string]string{
			"fileId":       srcObj.GetID(),
			"destFileName": newName,
		}
		if isFamily {
			formData["familyId"] = y.FamilyID
		}
		newObj = &Cloud189File{Icon: f.Icon} // 复用预览
	case *Cloud189Folder:
		fullUrl += "/renameFolder.action"
		formData = map[string]string{
			"folderId":       srcObj.GetID(),
			"destFolderName": newName,
		}
		if isFamily {
			formData["familyId"] = y.FamilyID
		}
		newObj = &Cloud189Folder{}
	default:
		return nil, errs.NotSupport
	}

	_, err := y.request(fullUrl, http.MethodPost, func(req *resty.Request) {
		req.SetContext(ctx).SetFormData(formData)
	}, nil, newObj, isFamily)
	if err != nil {
		return nil, err
	}
	return newObj, nil
}

func (y *Cloud189PC) Copy(ctx context.Context, srcObj, dstDir model.Obj) error {
	isFamily := y.isFamily()
	other := map[string]string{"targetFileName": dstDir.GetName()}

	resp, err := y.CreateBatchTask("COPY", IF(isFamily, y.FamilyID, ""), dstDir.GetID(), other, BatchTaskInfo{
		FileId:   srcObj.GetID(),
		FileName: srcObj.GetName(),
		IsFolder: BoolToNumber(srcObj.IsDir()),
	})

	if err != nil {
		return err
	}
	return y.WaitBatchTask("COPY", resp.TaskID, time.Second)
}

func (y *Cloud189PC) Remove(ctx context.Context, obj model.Obj) error {
	isFamily := y.isFamily()

	resp, err := y.CreateBatchTask("DELETE", IF(isFamily, y.FamilyID, ""), "", nil, BatchTaskInfo{
		FileId:   obj.GetID(),
		FileName: obj.GetName(),
		IsFolder: BoolToNumber(obj.IsDir()),
	})
	if err != nil {
		return err
	}
	// 批量任务数量限制，过快会导致无法删除
	return y.WaitBatchTask("DELETE", resp.TaskID, time.Millisecond*200)
}

func (y *Cloud189PC) Put(ctx context.Context, dstDir model.Obj, stream model.FileStreamer, up driver.UpdateProgress) (model.Obj, error) {
	return y.putFile(ctx, dstDir, stream, up, y.EnableCAS)
}

func (y *Cloud189PC) putFile(ctx context.Context, dstDir model.Obj, stream model.FileStreamer, up driver.UpdateProgress, casMode bool) (newObj model.Obj, err error) {
	// CAS 数据账号模式：真实文件传到数据账号，主账号只写占位
	if casMode && y.casClient != nil {
		return y.uploadCASViaDataClient(ctx, dstDir, stream, up)
	}
	overwrite := !y.storageConfig.NoOverwriteUpload
	isFamily := y.isFamily()
	uploadMethod := y.UploadMethod
	sourceName := stream.GetName()
	sourceDstDir := dstDir
	var uploadInfo *UploadHashInfo
	var casSourceObj model.Obj
	// 开启家庭云转存
	if !isFamily && y.FamilyTransfer {
		// 修改上传目标为家庭云文件夹
		transferDstDir := dstDir
		dstDir = y.familyTransferFolder

		// 使用临时文件名 不然一些特殊名字转存不了
		srcName := sourceName
		parts := strings.Split(srcName, ".")
		lastPart := parts[len(parts)-1]
		if len(parts) == 1 {
			lastPart = "zhlhlf" // 兜底
		}
		stream = &WrapFileStreamer{
			FileStreamer: stream,
			Name:         fmt.Sprintf("00-zhlhlf-00--%s.%s", uuid.NewString(), lastPart),
		}
		// 续传缓存按原始文件名匹配，避免每次重试的随机临时名导致永不命中
		ctx = withResumeKeyName(ctx, sourceName)

		// 使用家庭云上传
		isFamily = true
		overwrite = false

		defer func() {
			if newObj != nil {
				if casMode {
					obj := casSourceObj
					if obj == nil {
						obj = newObj
					}
					go y.Delete(context.TODO(), y.FamilyID, obj)
					go y.cleanFamilyTransferFile()
					return
				}
				// 转存家庭云文件到个人云
				err = y.SaveFamilyFileToPersonCloud(context.TODO(), y.FamilyID, newObj, transferDstDir, true)
				// 删除家庭云源文件
				go y.Delete(context.TODO(), y.FamilyID, newObj)
				// 批量任务有概率删不掉
				go y.cleanFamilyTransferFile()
				// 转存失败返回错误
				if err != nil {
					return
				}

				// 循环查找转存文件，最多尝试5次，每次间隔200ms
				const maxRetries = 5
				var file *Cloud189File

				for attempt := 1; attempt <= maxRetries; attempt++ {
					if attempt > 1 {
						time.Sleep(200 * time.Millisecond) // 等待天翼云盘同步
					}

					file, err = y.findFileByName(context.TODO(), newObj.GetName(), transferDstDir.GetID(), false)
					if err == nil {
						break // 找到文件，跳出循环
					}

					// 最后一次尝试失败 删除退出吧
					if attempt == maxRetries {
						if err != errs.ObjectNotFound {
							_ = y.Delete(context.TODO(), "", file) // 尝试删除不完整文件
							return
						}
					}
				}

				// 重命名转存文件
				newObj, err = y.Rename(context.TODO(), file, srcName)
				if err != nil {
					// 重命名失败删除源文件
					_ = y.Delete(context.TODO(), "", file)
				}
				return
			}
		}()
	}

	switch uploadMethod {
	case "resumable":
		if isFamily || casMode {
			// 官方断点续传接口目前只验证了个人云；家庭云/CAS 仍走多线程分片。
			newObj, uploadInfo, err = y.FastUploadWithInfo(ctx, dstDir, stream, up, isFamily, overwrite)
		} else {
			newObj, err = y.ResumeUpload(ctx, dstDir, stream, up, overwrite)
		}
	case "rapid":
		newObj, uploadInfo, err = y.FastUploadWithInfo(ctx, dstDir, stream, up, isFamily, overwrite)
	default:
		newObj, uploadInfo, err = y.FastUploadWithInfo(ctx, dstDir, stream, up, isFamily, overwrite)
	}
	if err != nil {
		return nil, err
	}
	if casMode && !y.isFamily() && y.FamilyTransfer {
		casSourceObj = newObj
	}
	if !casMode {
		return newObj, nil
	}
	if uploadInfo != nil {
		uploadInfo.Name = sourceName
	}
	casObj, err := y.uploadCASPlaceholder(ctx, sourceDstDir, uploadInfo)
	if err != nil {
		return nil, err
	}
	if newObj != nil && !(!y.isFamily() && y.FamilyTransfer) {
		if err = y.Delete(context.TODO(), IF(y.isFamily(), y.FamilyID, ""), newObj); err != nil {
			return nil, err
		}
	}
	return casObj, nil
}

func (y *Cloud189PC) GetDetails(ctx context.Context) (*model.StorageDetails, error) {
	capacityInfo, err := y.getCapacityInfo(ctx)
	if err != nil {
		return nil, err
	}
	var total, used int64
	if y.isFamily() {
		total = capacityInfo.FamilyCapacityInfo.TotalSize
		used = capacityInfo.FamilyCapacityInfo.UsedSize
	} else {
		total = capacityInfo.CloudCapacityInfo.TotalSize
		used = capacityInfo.CloudCapacityInfo.UsedSize
	}
	return &model.StorageDetails{
		DiskUsage: model.DiskUsage{
			TotalSpace: total,
			UsedSpace:  used,
		},
	}, nil
}
