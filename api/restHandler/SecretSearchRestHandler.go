package restHandler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/devtron-labs/devtron/api/restHandler/common"
	"github.com/devtron-labs/devtron/pkg/auth/authorisation/casbin"
	"github.com/devtron-labs/devtron/pkg/auth/user"
	"github.com/devtron-labs/devtron/pkg/pipeline"
	"github.com/devtron-labs/devtron/pkg/pipeline/bean"
	"go.uber.org/zap"
)

type SecretSearchRestHandler interface {
	SearchClusterSecrets(w http.ResponseWriter, r *http.Request)
	RevealSecretValue(w http.ResponseWriter, r *http.Request)
}

type SecretSearchRestHandlerImpl struct {
	logger              *zap.SugaredLogger
	userAuthService     user.UserService
	enforcer            casbin.Enforcer
	secretSearchService pipeline.SecretSearchService
}

func NewSecretSearchRestHandlerImpl(logger *zap.SugaredLogger, userAuthService user.UserService, enforcer casbin.Enforcer, secretSearchService pipeline.SecretSearchService) *SecretSearchRestHandlerImpl {
	return &SecretSearchRestHandlerImpl{
		logger:              logger,
		userAuthService:     userAuthService,
		enforcer:            enforcer,
		secretSearchService: secretSearchService,
	}
}

func (handler *SecretSearchRestHandlerImpl) SearchClusterSecrets(w http.ResponseWriter, r *http.Request) {
	userId, err := handler.userAuthService.GetLoggedInUser(r)
	if userId == 0 || err != nil {
		common.HandleUnauthorized(w, r)
		return
	}
	if !handler.isAuthorized(r) {
		common.WriteJsonResp(w, fmt.Errorf("unauthorized user"), nil, http.StatusForbidden)
		return
	}

	clusterId, err := strconv.Atoi(r.URL.Query().Get("clusterId"))
	if err != nil || clusterId <= 0 {
		common.WriteJsonResp(w, fmt.Errorf("valid clusterId is required"), nil, http.StatusBadRequest)
		return
	}
	searchQuery := strings.TrimSpace(r.URL.Query().Get("search"))
	if searchQuery == "" {
		common.WriteJsonResp(w, fmt.Errorf("search query is required"), nil, http.StatusBadRequest)
		return
	}

	res, err := handler.secretSearchService.SearchClusterSecrets(clusterId, r.URL.Query().Get("namespace"), searchQuery)
	if err != nil {
		handler.logger.Errorw("service err, SearchClusterSecrets", "err", err, "clusterId", clusterId, "query", searchQuery)
		common.WriteJsonResp(w, err, nil, http.StatusInternalServerError)
		return
	}
	common.WriteJsonResp(w, nil, res, http.StatusOK)
}

func (handler *SecretSearchRestHandlerImpl) RevealSecretValue(w http.ResponseWriter, r *http.Request) {
	userId, err := handler.userAuthService.GetLoggedInUser(r)
	if userId == 0 || err != nil {
		common.HandleUnauthorized(w, r)
		return
	}
	if !handler.isAuthorized(r) {
		common.WriteJsonResp(w, fmt.Errorf("unauthorized user"), nil, http.StatusForbidden)
		return
	}

	var revealRequest bean.SecretRevealRequest
	if err := json.NewDecoder(r.Body).Decode(&revealRequest); err != nil {
		common.WriteJsonResp(w, err, nil, http.StatusBadRequest)
		return
	}
	if revealRequest.ClusterId <= 0 || revealRequest.Namespace == "" || revealRequest.Name == "" || revealRequest.Key == "" {
		common.WriteJsonResp(w, fmt.Errorf("clusterId, namespace, secret name and key are required"), nil, http.StatusBadRequest)
		return
	}
	revealRequest.UserId = userId

	res, err := handler.secretSearchService.RevealSecretValue(&revealRequest)
	if err != nil {
		handler.logger.Errorw("service err, RevealSecretValue", "err", err,
			"clusterId", revealRequest.ClusterId,
			"namespace", revealRequest.Namespace,
			"secretName", revealRequest.Name,
			"secretKey", revealRequest.Key,
		)
		common.WriteJsonResp(w, err, nil, http.StatusInternalServerError)
		return
	}
	common.WriteJsonResp(w, nil, res, http.StatusOK)
}

func (handler *SecretSearchRestHandlerImpl) isAuthorized(r *http.Request) bool {
	token := r.Header.Get("token")
	return handler.enforcer.Enforce(token, casbin.ResourceGlobal, casbin.ActionGet, "*")
}
