// Copyright 2022 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package packages

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	auth_model "gitea.dev/models/auth"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"

	"github.com/golang-jwt/jwt/v5"
)

type packageClaims struct {
	jwt.RegisteredClaims
	PackageMeta
}
type PackageMeta struct {
	UserID            int64
	Scope             auth_model.AccessTokenScope
	ActionsUserTaskID int64
	SlithubNotBefore  int64 `json:"-"`                               // slithub: BR-IAM-06-029
	SlithubGrantID    int64 `json:"slithub_grant_id,omitempty"`      // slithub: BR-IAM-05-015
	SlithubDeployKey  int64 `json:"slithub_deploy_key_id,omitempty"` // slithub: BR-IAM-05-020
}

func CreateAuthorizationToken(u *user_model.User, packageScope auth_model.AccessTokenScope, slithubGrantID ...int64) (string, error) { // slithub: BR-IAM-05-015
	now := time.Now()

	actionsUserTaskID, _ := user_model.GetActionsUserTaskID(u)
	claims := packageClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(now.Add(24 * time.Hour)),
			NotBefore: jwt.NewNumericDate(now),
		},
		PackageMeta: PackageMeta{
			UserID:            u.ID,
			Scope:             packageScope,
			ActionsUserTaskID: actionsUserTaskID,
		},
	}
	if len(slithubGrantID) > 0 { // slithub: BR-IAM-05-015
		claims.SlithubGrantID = slithubGrantID[0] // slithub: BR-IAM-05-015
	} // slithub: BR-IAM-05-015
	claims.SlithubDeployKey, _ = user_model.GetDeployKeyUserDeployKeyID(u) // slithub: BR-IAM-05-020
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)

	tokenString, err := token.SignedString(setting.GetGeneralTokenSigningSecret())
	if err != nil {
		return "", err
	}

	return tokenString, nil
}

func ParseAuthorizationRequest(req *http.Request) (*PackageMeta, error) {
	h := req.Header.Get("Authorization")
	if h == "" {
		return nil, nil //nolint:nilnil // the auth method is not applicable
	}

	parts := strings.SplitN(h, " ", 2)
	if len(parts) != 2 {
		log.Error("split token failed") // slithub: BR-IAM-05-020
		return nil, errors.New("split token failed")
	}

	return ParseAuthorizationToken(parts[1])
}

func ParseAuthorizationToken(tokenStr string) (*PackageMeta, error) {
	token, err := jwt.ParseWithClaims(tokenStr, &packageClaims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return setting.GetGeneralTokenSigningSecret(), nil
	})
	if err != nil {
		return nil, err
	}

	c, ok := token.Claims.(*packageClaims)
	if !token.Valid || !ok {
		return nil, errors.New("invalid token claim")
	}

	if c.NotBefore != nil { // slithub: BR-IAM-06-029
		c.SlithubNotBefore = c.NotBefore.Unix() // slithub: BR-IAM-06-029
	} // slithub: BR-IAM-06-029
	return &c.PackageMeta, nil
}
