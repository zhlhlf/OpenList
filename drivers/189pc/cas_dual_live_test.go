//go:build livecas

package _189pc

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/OpenListTeam/OpenList/v4/drivers/base"
	"github.com/OpenListTeam/OpenList/v4/internal/conf"
	"github.com/OpenListTeam/OpenList/v4/internal/model"
	"github.com/OpenListTeam/OpenList/v4/internal/stream"
)

// TestCASDualLive 实测 CAS 双账号链路：
//
//	主号建目录 -> Put（真实数据传到 cas_access_token 账号）-> 主号只剩 .bin 占位
//	-> List 解出原文件 -> Link（切到数据账号按 md5 恢复临时文件）-> 下载校验 md5 -> 清理
//
// 运行：
//
//	CAS_TOKEN=... MAIN_TOKEN=... go test ./drivers/189pc -tags livecas -run TestCASDualLive -v -timeout 300s
func envOr(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

func TestCASDualLive(t *testing.T) {
	casToken := envOr("CAS_TOKEN", "")
	mainToken := envOr("MAIN_TOKEN", "")
	if casToken == "" || mainToken == "" {
		t.Skip("set CAS_TOKEN and MAIN_TOKEN")
	}
	ctx := context.Background()
	if conf.Conf == nil {
		conf.Conf = &conf.Config{}
	}
	base.InitClient()

	y := &Cloud189PC{}
	y.Addition = Addition{
		AccessToken:    mainToken,
		EnableCAS:      true,
		CASAccessToken: casToken,
		Type:           "personal",
		UploadMethod:   "rapid",
		CASEncoding:    "base64",
	}
	y.RootFolderID = "-11"
	y.storageConfig = config
	if err := y.Init(ctx); err != nil {
		t.Fatalf("init main: %v", err)
	}
	if y.casClient == nil {
		t.Fatalf("cas client not initialized")
	}
	t.Logf("main=%s cas=%s", maskToken(y.tokenInfo.AccessToken), maskToken(y.casClient.tokenInfo.AccessToken))

	root := &model.Object{ID: "-11", Name: "root", IsFolder: true}
	dirName := fmt.Sprintf("castest-%d", time.Now().Unix())
	dir, err := y.MakeDir(ctx, root, dirName)
	if err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	t.Logf("dir=%s id=%s", dir.GetName(), dir.GetID())
	defer func() {
		if err := y.Remove(context.Background(), dir); err != nil {
			t.Logf("cleanup dir: %v", err)
		}
	}()

	data := make([]byte, 1<<20)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	want := md5.Sum(data)
	fs := &stream.FileStream{
		Ctx:      ctx,
		Obj:      &model.Object{Name: "hello-cas.bin", Size: int64(len(data))},
		Reader:   bytes.NewReader(data),
		Mimetype: "application/octet-stream",
	}
	obj, err := y.Put(ctx, dir, fs, func(float64) {})
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	t.Logf("put obj=%s size=%d id=%s", obj.GetName(), obj.GetSize(), obj.GetID())

	list, err := y.List(ctx, dir, model.ListArgs{})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var target model.Obj
	for _, o := range list {
		t.Logf("list item: %s size=%d dir=%v", o.GetName(), o.GetSize(), o.IsDir())
		if o.GetName() == "hello-cas.bin" {
			target = o
		}
	}
	if target == nil {
		t.Fatalf("placeholder not found in list")
	}

	var link *model.Link
	for i := 0; i < 5; i++ {
		link, err = y.Link(ctx, target, model.LinkArgs{})
		if err == nil {
			break
		}
		t.Logf("link attempt %d: %v", i+1, err)
		time.Sleep(2 * time.Second)
	}
	if err != nil {
		t.Fatalf("link: %v", err)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, link.URL, nil)
	for k, v := range link.Header {
		req.Header[k] = v
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("download: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if resp.StatusCode != 200 {
		head := body
		if len(head) > 200 {
			head = head[:200]
		}
		t.Fatalf("download status=%d body=%s", resp.StatusCode, string(head))
	}
	got := md5.Sum(body)
	if hex.EncodeToString(got[:]) != hex.EncodeToString(want[:]) {
		t.Fatalf("md5 mismatch got=%s want=%s len=%d", hex.EncodeToString(got[:]), hex.EncodeToString(want[:]), len(body))
	}
	t.Logf("download ok, %d bytes, md5=%s", len(body), hex.EncodeToString(got[:]))

	if err := y.Remove(ctx, target); err != nil {
		t.Logf("remove placeholder: %v", err)
	} else {
		t.Logf("placeholder removed")
	}
}
