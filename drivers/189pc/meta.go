package _189pc

import (
	"github.com/OpenListTeam/OpenList/v4/internal/driver"
	"github.com/OpenListTeam/OpenList/v4/internal/op"
)

type Addition struct {
	Username    string `json:"username" required:"false"`
	Password    string `json:"password" required:"false"`
	AccessToken string `json:"access_token" required:"false"`
	VCode       string `json:"validate_code"`
	driver.RootID
	OrderBy        string `json:"order_by" type:"select" options:"filename,filesize,lastOpTime" default:"filename"`
	OrderDirection string `json:"order_direction" type:"select" options:"asc,desc" default:"asc"`
	Type           string `json:"type" type:"select" options:"personal,family" default:"personal"`
	FamilyID       string `json:"family_id"`
	UploadMethod   string `json:"upload_method" type:"select" options:"rapid,resumable" default:"rapid" help:"rapid=多线程分片上传；resumable=官方断点续传（上传中断/进程重启后可续传）"`
	UploadThread   string `json:"upload_thread" default:"3" help:"1<=thread<=32"`
	FamilyTransfer bool   `json:"family_transfer"`
	EnableCAS      bool   `json:"enable_cas" help:"Upload real file data and keep a small .bin CAS placeholder"`
	CASEncoding    string `json:"cas_encoding" type:"select" options:"base64,base32768" default:"base64" help:"CAS placeholder filename encoding"`
	CASAccessToken string `json:"cas_access_token" required:"false" help:"CAS 数据账号（如铂金号）的 accessToken：真实数据由它上传并生成下载链接，主账号只写 .bin 占位；留空则用主账号"`
	NoUseOcr       bool   `json:"no_use_ocr"`
}

var config = driver.Config{
	Name:        "189CloudPC",
	DefaultRoot: "-11",
	CheckStatus: true,
}

func init() {
	op.RegisterDriver(func() driver.Driver {
		return &Cloud189PC{}
	})
}
