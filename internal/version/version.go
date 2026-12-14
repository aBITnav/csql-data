package version

import (
	"fmt"
	"runtime"
)

var (
	Version = "5.0.0"
	Commit  = "dev"
	Date    = "unknown"
)

func String() string {
	return fmt.Sprintf("csql-data %s (commit=%s built=%s %s %s/%s)",
		Version, Commit, Date, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}
