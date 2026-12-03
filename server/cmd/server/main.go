package main

import (
	"context"
	"log"
	"os"

	"ManScan/server/internal/app"
	"ManScan/server/internal/pkg/portscan"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == portscan.WorkerArgument {
		if err := portscan.RunWorker(context.Background(), os.Stdin, os.Stdout); err != nil {
			os.Exit(1)
		}
		return
	}
	if err := app.Run(); err != nil {
		log.Fatalf("启动服务失败: %v", err)
	}
}
