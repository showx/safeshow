package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/ywshow/safeshow/internal/detector"
)

func main() {
	format := flag.String("format", "text", "输出格式: text | json")
	quiet := flag.Bool("quiet", false, "仅在检测失败时返回非 0 退出码，不输出多余信息到 stderr")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "safeshow - Linux 安全巡检工具\n\n")
		fmt.Fprintf(os.Stderr, "用法:\n  %s [选项]\n\n选项:\n", os.Args[0])
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\n示例:\n  %s\n  %s -format json\n", os.Args[0], os.Args[0])
	}
	flag.Parse()

	result := detector.Detect()

	var err error
	switch *format {
	case "json":
		err = detector.WriteJSON(os.Stdout, result)
	case "text":
		err = detector.WriteText(os.Stdout, result)
	default:
		fmt.Fprintf(os.Stderr, "不支持的输出格式: %s\n", *format)
		os.Exit(2)
	}
	if err != nil {
		if !*quiet {
			fmt.Fprintf(os.Stderr, "输出失败: %v\n", err)
		}
		os.Exit(1)
	}

	if !result.Detected {
		os.Exit(1)
	}
}
