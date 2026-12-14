package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/aBITnav/csql-data/internal/cli"
)

func main() {
	root := cli.NewRootCmd(os.Stdin, os.Stdout, os.Stderr)
	err := root.ExecuteContext(context.Background())
	if err == nil {
		return
	}

	code := 1
	var exitErr *cli.ExitError
	if errors.As(err, &exitErr) {
		code = exitErr.Code
		if exitErr.Err != nil {
			err = exitErr.Err
		} else {
			os.Exit(code)
		}
	}

	if slices.Contains(os.Args[1:], "--agent") {
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
			"ok":      false,
			"message": err.Error(),
		})
		os.Exit(code)
	}

	fmt.Fprintf(os.Stderr, "Error: %v\n", err)
	os.Exit(code)
}
