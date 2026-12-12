package _189pc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/Max-Sum/base32768"
	"github.com/OpenListTeam/OpenList/v4/drivers/base"
	"github.com/OpenListTeam/OpenList/v4/internal/driver"
	"github.com/OpenListTeam/OpenList/v4/internal/model"
	"github.com/OpenListTeam/OpenList/v4/internal/stream"
	"github.com/OpenListTeam/OpenList/v4/pkg/utils"
	"github.com/go-resty/resty/v2"
	"github.com/google/uuid"
)

const (
	casKey     = "zhlhlf"
	casExt     = ".bin"
	casContent = "zhlhlf"

	// v2: nonce-based probabilistic obfuscation.
	// layout: 4-byte random nonce || 2-byte checksum || payload
	// (no version byte: checksum over key+nonce+body doubles as format tag)
	casNonceSize  = 4
	casCheckSize  = 2
	casHeaderSize = casNonceSize + casCheckSize
)

type casPayload struct {
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	MD5      string `json:"md5"`
	SliceMD5 string `json:"smd5"`
}

type casObject struct {
	model.Obj
	payload *casPayload
}

func (o *casObject) GetName() string {
	return o.payload.Name
}

func (o *casObject) GetSize() int64 {
	return o.payload.Size
}

func (o *casObject) GetHash() utils.HashInfo {
	return utils.NewHashInfo(utils.MD5, o.payload.MD5)
}

func encodeCASName(info *UploadHashInfo, encoding string) (string, error) {
	if info == nil {
		return "", fmt.Errorf("missing cas upload info")
	}
	payload, err := utils.Json.Marshal(casPayload{
		Name:     info.Name,
		Size:     info.Size,
		MD5:      info.FileMD5,
		SliceMD5: info.SliceMD5,
	})
	if err != nil {
		return "", err
	}
	// v2: each encoding gets a fresh random nonce, so the same
	// info never produces the same .bin name twice.
	nonce := make([]byte, casNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("cas nonce: %w", err)
	}
	body := xorCASv2(payload, nonce)
	data := make([]byte, 0, casHeaderSize+len(body))
	data = append(data, nonce...)
	data = append(data, casChecksum(nonce, body)...)
	data = append(data, body...)
	encoded := base64.RawURLEncoding.EncodeToString(data)
	if encoding == "base32768" {
		encoded = base32768.SafeEncoding.EncodeToString(data)
	}
	return encoded + casExt, nil
}

func decodeCASName(name string) (*casPayload, error) {
	if !strings.HasSuffix(strings.ToLower(name), casExt) {
		return nil, fmt.Errorf("not a cas bin")
	}
	rawName := strings.TrimSuffix(name, path.Ext(name))
	var data []byte
	var err error
	if strings.ContainsFunc(rawName, func(r rune) bool { return r > 127 }) {
		data, err = base32768.SafeEncoding.DecodeString(rawName)
	} else {
		data, err = base64.RawURLEncoding.DecodeString(rawName)
	}
	if err != nil {
		return nil, err
	}
	if len(data) < casHeaderSize {
		return nil, fmt.Errorf("not a cas bin")
	}
	nonce := data[:casNonceSize]
	checksum := data[casNonceSize:casHeaderSize]
	body := data[casHeaderSize:]
	if !bytes.Equal(checksum, casChecksum(nonce, body)) {
		return nil, fmt.Errorf("cas checksum mismatch")
	}
	payload := xorCASv2(body, nonce)
	var p casPayload
	if err = utils.Json.Unmarshal(payload, &p); err != nil {
		return nil, err
	}
	if p.Name == "" || p.Size < 0 || p.MD5 == "" {
		return nil, fmt.Errorf("invalid cas payload")
	}
	if p.SliceMD5 == "" {
		p.SliceMD5 = p.MD5
	}
	return &p, nil
}

// xorCASv2 derives a keystream from the secret and the per-file nonce
// via SHA-256 in counter mode, then XORs the payload with it.
func xorCASv2(data, nonce []byte) []byte {
	out := make([]byte, len(data))
	keystream := make([]byte, 0, 32)
	counter := uint32(0)
	for off := 0; off < len(data); off += 32 {
		h := sha256.New()
		h.Write([]byte(casKey))
		h.Write(nonce)
		var ctr [4]byte
		binary.BigEndian.PutUint32(ctr[:], counter)
		h.Write(ctr[:])
		keystream = h.Sum(keystream[:0])
		copy(out[off:], keystream)
		counter++
	}
	for i := range out {
		out[i] ^= data[i]
	}
	return out
}

// casChecksum is a truncated SHA-256 digest over key+nonce+body, used
// both to validate the blob and to distinguish cas names from random ones.
func casChecksum(nonce, body []byte) []byte {
	h := sha256.New()
	h.Write([]byte(casKey))
	h.Write(nonce)
	h.Write(body)
	return h.Sum(nil)[:casCheckSize]
}

func (y *Cloud189PC) decorateCASObjects(objs []model.Obj) []model.Obj {
	if !y.EnableCAS {
		return objs
	}
	for i, obj := range objs {
		if obj.IsDir() {
			continue
		}
		payload, err := decodeCASName(obj.GetName())
		if err != nil {
			continue
		}
		objs[i] = &casObject{Obj: obj, payload: payload}
	}
	return objs
}

func (y *Cloud189PC) uploadCASPlaceholder(ctx context.Context, dstDir model.Obj, info *UploadHashInfo) (model.Obj, error) {
	casName, err := encodeCASName(info, y.CASEncoding)
	if err != nil {
		return nil, err
	}
	payload, err := decodeCASName(casName)
	if err != nil {
		return nil, err
	}
	content := []byte(casContent)
	now := time.Now()
	obj := &model.Object{
		Name:     casName,
		Size:     int64(len(content)),
		Modified: now,
		Ctime:    now,
		HashInfo: utils.NewHashInfo(utils.MD5, utils.HashData(utils.MD5, content)),
	}
	fs := &stream.FileStream{
		Ctx:      ctx,
		Obj:      obj,
		Reader:   bytes.NewReader(content),
		Mimetype: "application/octet-stream",
	}
	casObj, err := y.putFile(ctx, dstDir, fs, func(float64) {}, false)
	if err != nil {
		return nil, err
	}
	return &casObject{Obj: casObj, payload: payload}, nil
}

// initCASClient 用 cas_access_token 建一个独立的数据面客户端。
// 主账号只写 .bin 占位；真实数据的上传/恢复/下载链接都走这个客户端。
func (y *Cloud189PC) initCASClient() error {
	token := strings.TrimSpace(y.CASAccessToken)
	c := &Cloud189PC{Addition: y.Addition, storageConfig: y.storageConfig}
	c.Addition.AccessToken = token
	c.Addition.Username = ""
	c.Addition.Password = ""
	c.Addition.VCode = ""
	c.Addition.EnableCAS = false
	c.Addition.FamilyTransfer = false
	c.Addition.RootFolderID = "-11"
	c.Addition.FamilyID = ""
	c.Addition.Type = "personal"
	c.RootFolderID = "-11"
	c.client = base.NewRestyClient().SetHeaders(map[string]string{
		"Accept":  "application/json;charset=UTF-8",
		"Referer": WEB_URL,
	})
	c.tokenInfo = &AppSessionResp{AccessToken: token}
	if err := c.refreshSession(); err != nil {
		return err
	}
	y.casClient = c
	utils.Log.Infof("[189pc] CAS 数据账号已就绪: %s", maskToken(c.tokenInfo.AccessToken))
	return nil
}

// uploadCASViaDataClient 真实文件传到数据账号并从账号目录删除，主账号只写 .bin 占位。
// 依赖 189 的秒传/去重池：删除目录文件后数据仍在，下载时按 md5 在数据账号里恢复。
func (y *Cloud189PC) uploadCASViaDataClient(ctx context.Context, dstDir model.Obj, stream model.FileStreamer, up driver.UpdateProgress) (model.Obj, error) {
	data := y.casClient
	if data == nil {
		return nil, fmt.Errorf("189 cas: 数据账号未初始化")
	}
	sourceName := stream.GetName()
	// 数据账号里用随机临时名，传完即删，避免同名并发冲突/特殊字符失败
	tmpName := fmt.Sprintf("00-jczhl-00--%s%s", uuid.NewString(), path.Ext(sourceName))
	stream = &WrapFileStreamer{FileStreamer: stream, Name: tmpName}
	dir, err := data.casDir(ctx)
	if err != nil {
		return nil, err
	}
	realObj, info, err := data.FastUploadWithInfo(ctx, dir, stream, up, false, true)
	if err != nil {
		return nil, err
	}
	if info == nil {
		return nil, fmt.Errorf("189 cas: 数据账号上传未返回 md5 信息")
	}
	if realObj != nil {
		go func() {
			if derr := data.Delete(context.TODO(), "", realObj); derr != nil {
				utils.Log.Errorf("189 cas: 删除数据账号临时文件失败: %s", derr)
			}
		}()
	}
	info.Name = sourceName
	return y.uploadCASPlaceholder(ctx, dstDir, info)
}

// casDataDirName 是 CAS 数据账号里存放真实数据的目录，避免临时文件堆在根目录。
const casDataDirName = "jczhl-ls-oplist"

// casDir 返回 CAS 数据账号的专用目录，不存在则创建一次并缓存。
func (y *Cloud189PC) casDir(ctx context.Context) (model.Obj, error) {
	y.casDirMu.Lock()
	defer y.casDirMu.Unlock()
	if y.casRootFolder != nil {
		return y.casRootFolder, nil
	}
	root := &model.Object{ID: "-11", Name: "root", IsFolder: true}
	objs, err := y.getFiles(ctx, root.GetID(), false)
	if err != nil {
		return nil, err
	}
	for _, obj := range objs {
		if obj.IsDir() && obj.GetName() == casDataDirName {
			y.casRootFolder = obj
			return obj, nil
		}
	}
	folder, err := y.MakeDir(ctx, root, casDataDirName)
	if err != nil {
		return nil, err
	}
	y.casRootFolder = folder
	return folder, nil
}

// deleteCASTempAsync 异步删除 CAS 临时文件：批量任务偶发失败，失败后重试，
// 全部失败再打错误日志（带文件名，便于定位残留）。
func deleteCASTempAsync(client *Cloud189PC, familyID string, obj model.Obj) {
	go func() {
		name := obj.GetName()
		for attempt := 1; attempt <= 3; attempt++ {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			err := client.Delete(ctx, familyID, obj)
			cancel()
			if err == nil {
				utils.Log.Debugf("[189pc] CAS 临时文件已删除: %s", name)
				return
			}
			utils.Log.Warnf("[189pc] CAS 临时文件删除失败(%s) 第 %d 次: %s", name, attempt, err)
			time.Sleep(time.Duration(attempt) * time.Second)
		}
		utils.Log.Errorf("[189pc] CAS 临时文件删除失败(%s): 重试 3 次后放弃", name)
	}()
}

// linkCASViaDataClient 在数据账号里按 md5 恢复出临时文件拿下载链接，用完删除。
func (y *Cloud189PC) linkCASViaDataClient(ctx context.Context, obj *casObject, args model.LinkArgs) (*model.Link, error) {
	data := y.casClient
	if data == nil {
		return nil, fmt.Errorf("189 cas: 数据账号未初始化")
	}
	restoreInfo := &casPayload{
		Name:     fmt.Sprintf("00-zhlhlf-00--%s%s", uuid.NewString(), path.Ext(obj.payload.Name)),
		Size:     obj.payload.Size,
		MD5:      obj.payload.MD5,
		SliceMD5: obj.payload.SliceMD5,
	}
	dir, err := data.casDir(ctx)
	if err != nil {
		return nil, err
	}
	restored, err := data.restoreCASDirect(ctx, dir, restoreInfo, false, true)
	if err != nil {
		return nil, err
	}
	link, linkErr := data.linkObj(ctx, restored, args, false)
	deleteCASTempAsync(data, "", restored)
	return link, linkErr
}

func (y *Cloud189PC) linkCAS(ctx context.Context, obj *casObject, args model.LinkArgs) (*model.Link, error) {
	if y.casClient != nil {
		return y.linkCASViaDataClient(ctx, obj, args)
	}
	if y.familyTransferFolder == nil || y.familyTransferFolder.GetID() == "" {
		if err := y.createFamilyTransferFolder(); err != nil {
			return nil, err
		}
	}
	restoreInfo := &casPayload{
		Name:     fmt.Sprintf("00-zhlhlf-00--%s%s", uuid.NewString(), path.Ext(obj.payload.Name)),
		Size:     obj.payload.Size,
		MD5:      obj.payload.MD5,
		SliceMD5: obj.payload.SliceMD5,
	}
	restored, err := y.restoreCASDirect(ctx, y.familyTransferFolder, restoreInfo, true, true)
	if err != nil {
		return nil, err
	}
	link, linkErr := y.linkObj(ctx, restored, args, true)
	deleteCASTempAsync(y, y.FamilyID, restored)
	return link, linkErr
}

func (y *Cloud189PC) restoreCASDirect(ctx context.Context, dstDir model.Obj, info *casPayload, isFamily bool, overwrite bool) (model.Obj, error) {
	sliceSize := partSize(info.Size)
	fullUrl := UPLOAD_URL
	if isFamily {
		fullUrl += "/family"
	} else {
		fullUrl += "/person"
	}
	params := Params{
		"parentFolderId": dstDir.GetID(),
		"fileName":       url.QueryEscape(info.Name),
		"fileSize":       fmt.Sprint(info.Size),
		"fileMd5":        strings.ToUpper(info.MD5),
		"sliceSize":      fmt.Sprint(sliceSize),
		"sliceMd5":       strings.ToUpper(info.SliceMD5),
	}
	if isFamily {
		params.Set("familyId", y.FamilyID)
	}
	var uploadInfo InitMultiUploadResp
	_, err := y.request(fullUrl+"/initMultiUpload", http.MethodGet, func(req *resty.Request) {
		req.SetContext(ctx)
	}, params, &uploadInfo, isFamily)
	if err != nil {
		return nil, err
	}
	if uploadInfo.Data.FileDataExists != 1 {
		return nil, fmt.Errorf("cas restore failed: source file data does not exist in cloud")
	}
	var resp CommitMultiUploadFileResp
	_, err = y.request(fullUrl+"/commitMultiUploadFile", http.MethodGet, func(req *resty.Request) {
		req.SetContext(ctx)
	}, Params{
		"uploadFileId": uploadInfo.Data.UploadFileID,
		"isLog":        "0",
		"opertype":     IF(overwrite, "3", "1"),
	}, &resp, isFamily)
	if err != nil {
		return nil, err
	}
	return resp.toFile(), nil
}

func (y *Cloud189PC) linkObj(ctx context.Context, file model.Obj, args model.LinkArgs, isFamily bool) (*model.Link, error) {
	var downloadUrl struct {
		URL string `json:"fileDownloadUrl"`
	}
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
	downloadUrl.URL = strings.Replace(strings.ReplaceAll(downloadUrl.URL, "&amp;", "&"), "http://", "https://", 1)
	res, err := base.NoRedirectClient.R().SetContext(ctx).SetDoNotParseResponse(true).Get(downloadUrl.URL)
	if err != nil {
		return nil, err
	}
	defer res.RawBody().Close()
	if res.StatusCode() == 302 {
		downloadUrl.URL = res.Header().Get("location")
	}
	return &model.Link{
		URL: downloadUrl.URL,
		Header: http.Header{
			"User-Agent": []string{base.UserAgent},
		},
	}, nil
}
