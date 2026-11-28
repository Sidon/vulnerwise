// Package main pulls in deliberately vulnerable modules for trying vulnerwise.
// Do not deploy.
package main

import (
	"fmt"

	"github.com/dgrijalva/jwt-go"
	"github.com/gin-gonic/gin"
	"golang.org/x/text/language"
	"gopkg.in/yaml.v2"
)

func main() {
	_ = gin.New()
	_ = jwt.New(jwt.SigningMethodHS256)
	out, _ := yaml.Marshal(map[string]string{"lang": language.English.String()})
	fmt.Print(string(out))
}
