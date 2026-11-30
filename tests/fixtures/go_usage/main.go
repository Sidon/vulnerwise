// Package main is a fixture for the Go import scan.
package main

import (
	"fmt"
	"net/http"

	web "github.com/gin-gonic/gin"
	// "golang.org/x/net/html"
	. "golang.org/x/text/language"
	_ "gopkg.in/yaml.v2"

	"example.com/app/internal"
	"cloud.google.com/go/storage/bucket"
)

/*
import "golang.org/x/net/http2"
*/

func main() { fmt.Println(web.New(), http.StatusOK, English, internal.X, bucket.Y) }
