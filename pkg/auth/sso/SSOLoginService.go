/*
 * Copyright (c) 2020-2024. Devtron Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package sso

import (
	"context"
	"encoding/json"
	"fmt"
	globalConfig "github.com/devtron-labs/devtron/pkg/auth/authorisation/globalConfig"
	"github.com/devtron-labs/devtron/pkg/auth/user/bean"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/devtron-labs/common-lib/utils/k8s"
	internalUtil "github.com/devtron-labs/devtron/internal/util"
	"github.com/devtron-labs/devtron/pkg/auth/authentication"

	util2 "github.com/devtron-labs/devtron/util"
	"github.com/go-pg/pg"
	"go.uber.org/zap"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

type WorkloadIdentityStatusDto struct {
	WorkloadIdentityConfigured       bool   `json:"workloadIdentityConfigured"`
	ServiceAccountClientIdConfigured bool   `json:"serviceAccountClientIdConfigured"`
	PodLabelConfigured               bool   `json:"podLabelConfigured"`
	DexImage                         string `json:"dexImage"`
	DexSupportsClientAssertion       bool   `json:"dexSupportsClientAssertion"`
	RecommendedAssertionEnv          string `json:"recommendedAssertionEnv"`
	RecommendedClientIdEnv           string `json:"recommendedClientIdEnv"`
	RecommendedTenantEnv             string `json:"recommendedTenantEnv"`
}

type SSOLoginService interface {
	CreateSSOLogin(userInfo *bean.SSOLoginDto) (*bean.SSOLoginDto, error)
	UpdateSSOLogin(userInfo *bean.SSOLoginDto) (*bean.SSOLoginDto, error)
	GetById(id int32) (*bean.SSOLoginDto, error)
	GetAll() ([]*bean.SSOLoginDto, error)
	GetByName(name string) (*bean.SSOLoginDto, error)
	GetWorkloadIdentityStatus(ctx context.Context) (*WorkloadIdentityStatusDto, error)
}

type SSOLoginServiceImpl struct {
	logger                  *zap.SugaredLogger
	ssoLoginRepository      SSOLoginRepository
	K8sUtil                 *k8s.K8sServiceImpl
	devtronSecretConfig     *util2.DevtronSecretConfig
	userAuthOidcHelper      authentication.UserAuthOidcHelper
	globalAuthConfigService globalConfig.GlobalAuthorisationConfigService
}

type Config struct {
	Id     string                 `json:"id"`
	Type   string                 `json:"type"`
	Name   string                 `json:"name"`
	Config map[string]interface{} `json:"config"`
}

func (r *Config) IsSsoLdap() bool {
	return r.Name == LDAP
}

func isEnvVarReference(v interface{}) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}
	return envVarRefPattern.MatchString(strings.TrimSpace(s))
}

func stringConfigValue(cfg map[string]interface{}, key string) string {
	if cfg == nil {
		return ""
	}
	v, ok := cfg[key]
	if !ok || v == nil {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

func (r *Config) hasClientAssertion() bool {
	return stringConfigValue(r.Config, ClientAssertion) != ""
}

func (r *Config) secureCredentials() {
	if !r.hasClientAssertion() && !isEnvVarReference(r.Config[ClientID]) {
		r.secureCredentialValue(ClientID)
	}
	r.secureCredentialValue(ClientSecret)
	if r.IsSsoLdap() {
		r.secureCredentialValue(LdapBindPW)
		r.secureCredentialValue(LdapUsernamePrompt)
	}
}

func (r *Config) secureCredentialValue(credentialKey string) {
	if r.Config[credentialKey] != nil {
		r.Config[credentialKey] = ""
	}
}

func (r *Config) updateCredentialsFromBase(configFromDb *Config) {
	if r.hasClientAssertion() {
		delete(r.Config, ClientSecret)
	} else {
		delete(r.Config, ClientAssertion)
		r.updateSecretFromBase(configFromDb, ClientSecret)
	}
	r.updateSecretFromBase(configFromDb, ClientID)
	if r.IsSsoLdap() {
		r.updateSecretFromBase(configFromDb, LdapBindPW)
		r.updateSecretFromBase(configFromDb, LdapUsernamePrompt)
	}
}

func (r *Config) updateSecretFromBase(baseConfigData *Config, key string) {
	if r.Config[key] == "" && baseConfigData.Config[key] != nil {
		r.Config[key] = baseConfigData.Config[key]
	}
}

func (r *Config) validateConnectorConfig() error {
	return r.validateConnectorConfigWithMode(true)
}

func (r *Config) validateConnectorConfigWithMode(requireCredential bool) error {
	assertion := stringConfigValue(r.Config, ClientAssertion)
	secret := stringConfigValue(r.Config, ClientSecret)
	if assertion == "" {
		if requireCredential && strings.EqualFold(r.Type, MicrosoftConnectorType) && secret == "" {
			msg := "microsoft SSO connector requires either clientSecret or clientAssertion"
			return internalUtil.NewApiError(http.StatusBadRequest, msg, msg)
		}
		return nil
	}
	if !strings.EqualFold(r.Type, MicrosoftConnectorType) {
		return internalUtil.NewApiError(http.StatusBadRequest, "clientAssertion is only supported for the microsoft SSO connector", "clientAssertion is only supported for the microsoft SSO connector")
	}
	if secret != "" {
		return internalUtil.NewApiError(http.StatusBadRequest, "clientSecret and clientAssertion are mutually exclusive", "clientSecret and clientAssertion cannot both be set")
	}
	if !isValidClientAssertionPath(assertion) {
		msg := "clientAssertion must be an environment variable reference (e.g. $AZURE_FEDERATED_TOKEN_FILE) or an absolute path under /var/run/secrets/"
		return internalUtil.NewApiError(http.StatusBadRequest, msg, msg)
	}
	return nil
}

func isValidClientAssertionPath(val string) bool {
	if envVarRefPattern.MatchString(val) {
		return true
	}
	if !strings.HasPrefix(val, "/") || strings.Contains(val, "..") {
		return false
	}
	cleaned := path.Clean(val)
	return strings.HasPrefix(cleaned, "/var/run/secrets/")
}

func dexImageSupportsClientAssertion(image string) bool {
	idx := strings.LastIndex(image, ":")
	if idx < 0 || idx+1 >= len(image) {
		return false
	}
	tag := strings.TrimPrefix(image[idx+1:], "v")
	if at := strings.Index(tag, "@"); at >= 0 {
		tag = tag[:at]
	}
	parts := strings.Split(tag, ".")
	if len(parts) < 2 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(strings.Split(parts[1], "-")[0])
	if err1 != nil || err2 != nil {
		return false
	}
	return major > 2 || (major == 2 && minor >= 46)
}

var envVarRefPattern = regexp.MustCompile(`^\$[A-Z_][A-Z0-9_]*$`)

const (
	ClientID                     = "clientID"
	ClientSecret                 = "clientSecret"
	ClientAssertion              = "clientAssertion"
	LdapBindPW                   = "bindPW"
	LdapUsernamePrompt           = "usernamePrompt"
	LDAP                         = "LDAP"
	MicrosoftConnectorType       = "microsoft"
	DexDeploymentName            = "argocd-dex-server"
	DexServiceAccountName        = "argocd-dex-server"
	AzureWorkloadIdentityUse     = "azure.workload.identity/use"
	AzureWorkloadIdentityClient  = "azure.workload.identity/client-id"
	RecommendedAssertionEnv      = "$AZURE_FEDERATED_TOKEN_FILE"
	RecommendedClientIdEnv       = "$AZURE_CLIENT_ID"
	RecommendedTenantEnv         = "$AZURE_TENANT_ID"
)

func NewSSOLoginServiceImpl(
	logger *zap.SugaredLogger,
	ssoLoginRepository SSOLoginRepository,
	K8sUtil *k8s.K8sServiceImpl, envVariables *util2.EnvironmentVariables, userAuthOidcHelper authentication.UserAuthOidcHelper,
	globalAuthConfigService globalConfig.GlobalAuthorisationConfigService) *SSOLoginServiceImpl {
	serviceImpl := &SSOLoginServiceImpl{
		logger:                  logger,
		ssoLoginRepository:      ssoLoginRepository,
		K8sUtil:                 K8sUtil,
		devtronSecretConfig:     envVariables.DevtronSecretConfig,
		userAuthOidcHelper:      userAuthOidcHelper,
		globalAuthConfigService: globalAuthConfigService,
	}
	return serviceImpl
}

func (impl SSOLoginServiceImpl) CreateSSOLogin(request *bean.SSOLoginDto) (*bean.SSOLoginDto, error) {
	dbConnection := impl.ssoLoginRepository.GetConnection()
	tx, err := dbConnection.Begin()
	if err != nil {
		return nil, err
	}
	// Rollback tx on error.
	defer tx.Rollback()

	configDataByte, err := json.Marshal(request.Config)
	if err != nil {
		return nil, err
	}
	var createConfigData Config
	if err = json.Unmarshal(configDataByte, &createConfigData); err != nil {
		return nil, err
	}
	if err = createConfigData.validateConnectorConfig(); err != nil {
		return nil, err
	}
	if createConfigData.hasClientAssertion() {
		delete(createConfigData.Config, ClientSecret)
		configDataByte, err = json.Marshal(createConfigData)
		if err != nil {
			return nil, err
		}
		request.Config = configDataByte
	}

	existingModel, err := impl.ssoLoginRepository.GetActive()
	if err != nil && err != pg.ErrNoRows {
		impl.logger.Errorw("error in creating new sso login config", "error", err)
		return nil, err
	}
	if existingModel != nil && existingModel.Id > 0 {
		existingModel.Active = false
		existingModel.UpdatedOn = time.Now()
		existingModel.UpdatedBy = request.UserId
		_, err = impl.ssoLoginRepository.Update(existingModel, tx)
		if err != nil {
			impl.logger.Errorw("error in creating new sso login config", "error", err)
			return nil, err
		}
	}
	model := &SSOLoginModel{
		Name:   request.Name,
		Label:  request.Label,
		Config: string(configDataByte),
		Url:    request.Url,
	}
	model.Active = true
	model.CreatedBy = request.UserId
	model.UpdatedBy = request.UserId
	model.CreatedOn = time.Now()
	model.UpdatedOn = time.Now()
	_, err = impl.ssoLoginRepository.Create(model, tx)
	if err != nil {
		impl.logger.Errorw("error in creating new sso login config", "error", err)
		return nil, err
	}
	request.Id = model.Id

	//  updating/creating globalAuthConfig here, doing this here to improve user experience, but altogether they are different components
	if len(request.GlobalAuthConfigType) > 0 {
		_, err = impl.globalAuthConfigService.CreateOrUpdateGroupClaimsAuthConfig(tx, request.GlobalAuthConfigType, request.UserId)
		if err != nil {
			impl.logger.Errorw("error in CreateOrUpdateGroupClaimsAuthConfig", "err", err)
			return nil, err
		}
	}
	_, err = impl.updateDexConfig(request)
	if err != nil {
		impl.logger.Errorw("error in creating new sso login config", "error", err)
		return nil, err
	}

	err = tx.Commit()
	if err != nil {
		return nil, err
	}

	// update in memory data on sso add-update
	impl.userAuthOidcHelper.UpdateInMemoryDataOnSsoAddUpdate(request.Url)
	// Updating cache for globalAuthConfig
	impl.globalAuthConfigService.ReloadCache()
	return request, nil
}

func (impl SSOLoginServiceImpl) UpdateSSOLogin(request *bean.SSOLoginDto) (*bean.SSOLoginDto, error) {
	dbConnection := impl.ssoLoginRepository.GetConnection()
	tx, err := dbConnection.Begin()
	if err != nil {
		return nil, err
	}
	// Rollback tx on error.
	defer tx.Rollback()

	configDataByte, err := json.Marshal(request.Config)
	if err != nil {
		return nil, err
	}
	model, err := impl.ssoLoginRepository.GetById(request.Id)
	if err != nil {
		impl.logger.Errorw("error in update new sso login config", "error", err)
		return nil, err
	}

	existingModel, err := impl.ssoLoginRepository.GetActive()
	if err != nil && err != pg.ErrNoRows {
		impl.logger.Errorw("error in creating new sso login config", "error", err)
		return nil, err
	}
	if existingModel != nil && existingModel.Id > 0 {
		if existingModel.Id != model.Id {
			existingModel.Active = false
			existingModel.UpdatedOn = time.Now()
			existingModel.UpdatedBy = request.UserId
			_, err = impl.ssoLoginRepository.Update(existingModel, tx)
			if err != nil {
				impl.logger.Errorw("error in creating new sso login config", "error", err)
				return nil, err
			}
		}
	}
	configString := string(configDataByte)
	var configData Config
	err = json.Unmarshal([]byte(configString), &configData)
	if err != nil {
		impl.logger.Errorw("error while Unmarshalling configString", "error", err)
		return nil, err
	}
	var modelConfigData Config
	err = json.Unmarshal([]byte(model.Config), &modelConfigData)
	if err != nil {
		impl.logger.Errorw("error while Unmarshalling model's config", "error", err)
		return nil, err
	}
	if err = configData.validateConnectorConfigWithMode(false); err != nil {
		return nil, err
	}
	configData.updateCredentialsFromBase(&modelConfigData)
	if err = configData.validateConnectorConfig(); err != nil {
		return nil, err
	}
	newConfigString, err := json.Marshal(configData)
	if err != nil {
		impl.logger.Errorw("error while Marshaling configData", "error", err)
		return nil, err
	}
	updatedConfig := string(newConfigString)
	model.Label = request.Label
	model.Url = request.Url
	model.Config = updatedConfig
	model.Active = true
	model.UpdatedBy = request.UserId
	model.UpdatedOn = time.Now()
	_, err = impl.ssoLoginRepository.Update(model, tx)
	if err != nil {
		impl.logger.Errorw("error in creating new sso login config", "error", err)
		return nil, err
	}
	request.Config = newConfigString

	//  updating/creating globalAuthConfig here, doing this here to improve user experience, but altogether they are different components
	if len(request.GlobalAuthConfigType) > 0 {
		_, err = impl.globalAuthConfigService.CreateOrUpdateGroupClaimsAuthConfig(tx, request.GlobalAuthConfigType, request.UserId)
		if err != nil {
			impl.logger.Errorw("error in CreateOrUpdateGroupClaimsAuthConfig", "err", err, "globalAuthConfigType", request.GlobalAuthConfigType)
			return nil, err
		}
	}
	_, err = impl.updateDexConfig(request)
	if err != nil {
		impl.logger.Errorw("error in creating new sso login config", "error", err)
		return nil, err
	}

	err = tx.Commit()
	if err != nil {
		return nil, err
	}

	// update in memory data on sso add-update
	impl.userAuthOidcHelper.UpdateInMemoryDataOnSsoAddUpdate(request.Url)
	// Updating cache for globalAuthConfig
	impl.globalAuthConfigService.ReloadCache()
	return request, nil
}

func (impl SSOLoginServiceImpl) updateDexConfig(request *bean.SSOLoginDto) (bool, error) {
	flag := false
	k8sClient, err := impl.K8sUtil.GetClientForInCluster()
	if err != nil {
		impl.logger.Errorw("exception in fetching client", "error", err)
		return flag, err
	}
	updateSuccess := false
	retryCount := 0
	for !updateSuccess && retryCount < 3 {
		retryCount = retryCount + 1
		secret, err := impl.K8sUtil.GetSecret(impl.devtronSecretConfig.DevtronDexSecretNamespace, impl.devtronSecretConfig.DevtronSecretName, k8sClient)
		if err != nil {
			impl.logger.Errorw("exception in fetching configmap", "error", err)
			return flag, err
		}
		updatedData, err := impl.updateSSODexConfigOnDevtronSecret(request.Config)
		if err != nil {
			impl.logger.Errorw("exception in update configmap sso config", "error", err)
			return flag, err
		}
		data := secret.Data
		if secret.Data == nil {
			data = make(map[string][]byte)
		}
		data["dex.config"] = []byte(updatedData["dex.config"])
		data["url"] = []byte(request.Url)
		secret.Data = data
		_, err = impl.K8sUtil.UpdateSecret(impl.devtronSecretConfig.DevtronDexSecretNamespace, secret, k8sClient)
		if err != nil {
			impl.logger.Warnw("config map update failed for sso config", "err", err)
			continue
		}
		if err == nil {
			impl.logger.Debugw("config map apply succeeded for sso config", "on retryCount", retryCount)
			updateSuccess = true
		}
	}
	if !updateSuccess {
		return flag, fmt.Errorf("resouce version not matched with config map attempted 3 times")
	}

	// TODO - END

	return true, nil
}

func (impl SSOLoginServiceImpl) updateSSODexConfigOnDevtronSecret(config json.RawMessage) (map[string]string, error) {
	connectorConfig := map[string][]json.RawMessage{}
	var connectors []json.RawMessage
	connectors = append(connectors, config)
	connectorConfig["connectors"] = connectors
	connectorsJsonByte, err := json.Marshal(connectorConfig)
	if err != nil {
		impl.logger.Errorw("exception in update configmap sso config", "error", err)
		return nil, err
	}
	connectorsYamlByte, err := yaml.JSONToYAML(connectorsJsonByte)
	if err != nil {
		impl.logger.Errorw("exception in update configmap sso config", "error", err)
		return nil, err
	}
	dexConfig := map[string]string{}
	dexConfig["dex.config"] = string(connectorsYamlByte)
	return dexConfig, nil
}

func (impl SSOLoginServiceImpl) GetById(id int32) (*bean.SSOLoginDto, error) {
	model, err := impl.ssoLoginRepository.GetById(id)
	if err != nil && err != pg.ErrNoRows {
		impl.logger.Errorw("error in update new sso login config", "error", err)
		return nil, err
	}
	if err == pg.ErrNoRows {
		return nil, nil
	}
	var config json.RawMessage
	err = json.Unmarshal([]byte(model.Config), &config)
	if err != nil {
		impl.logger.Warnw("error while Unmarshal", "error", err)
	}

	ssoLoginDto := &bean.SSOLoginDto{
		Id:     model.Id,
		Name:   model.Name,
		Label:  model.Label,
		Active: model.Active,
		Config: config,
		Url:    model.Url,
	}
	return ssoLoginDto, nil
}

func (impl SSOLoginServiceImpl) GetAll() ([]*bean.SSOLoginDto, error) {
	ssoConfigs := make([]*bean.SSOLoginDto, 0)

	models, err := impl.ssoLoginRepository.GetAll()
	if err != nil && err != pg.ErrNoRows {
		impl.logger.Errorw("error in update new sso login config", "error", err)
		return nil, err
	}
	if err == pg.ErrNoRows {
		return ssoConfigs, nil
	}
	for _, model := range models {
		var config json.RawMessage
		err = json.Unmarshal([]byte(model.Config), &config)
		if err != nil {
			impl.logger.Warnw("error while Unmarshal", "error", err)
		}

		ssoLoginDto := &bean.SSOLoginDto{
			Id:     model.Id,
			Name:   model.Name,
			Label:  model.Label,
			Active: model.Active,
			Url:    model.Url,
		}
		ssoConfigs = append(ssoConfigs, ssoLoginDto)
	}
	return ssoConfigs, nil
}

func (impl SSOLoginServiceImpl) GetByName(name string) (*bean.SSOLoginDto, error) {
	model, err := impl.ssoLoginRepository.GetByName(name)
	if err != nil && err != pg.ErrNoRows {
		impl.logger.Errorw("error in update new sso login config", "error", err)
		return nil, err
	}

	if err == pg.ErrNoRows {
		return nil, nil
	}
	var configData Config
	err = json.Unmarshal([]byte(model.Config), &configData)
	if err != nil {
		impl.logger.Errorw("error while Unmarshalling model's config", "error", err)
		return nil, err
	}
	configData.secureCredentials()
	configString, err := json.Marshal(configData)
	if err != nil {
		impl.logger.Errorw("error while Marshaling configData", "error", err)
		return nil, err
	}
	var config json.RawMessage
	err = json.Unmarshal(configString, &config)
	if err != nil {
		impl.logger.Warnw("error while Unmarshal", "error", err)
	}

	ssoLoginDto := &bean.SSOLoginDto{
		Id:     model.Id,
		Name:   model.Name,
		Label:  model.Label,
		Active: model.Active,
		Config: config,
		Url:    model.Url,
	}
	return ssoLoginDto, nil
}

func (impl SSOLoginServiceImpl) GetWorkloadIdentityStatus(ctx context.Context) (*WorkloadIdentityStatusDto, error) {
	status := &WorkloadIdentityStatusDto{
		RecommendedAssertionEnv: RecommendedAssertionEnv,
		RecommendedClientIdEnv:  RecommendedClientIdEnv,
		RecommendedTenantEnv:    RecommendedTenantEnv,
	}
	_, _, clientset, err := impl.K8sUtil.GetK8sInClusterConfigAndClients()
	if err != nil {
		impl.logger.Warnw("unable to create in-cluster k8s client for workload identity status", "err", err)
		return status, nil
	}
	ns := impl.devtronSecretConfig.DevtronDexSecretNamespace
	if ns == "" {
		ns = "devtroncd"
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	sa, err := clientset.CoreV1().ServiceAccounts(ns).Get(reqCtx, DexServiceAccountName, metav1.GetOptions{})
	if err != nil {
		impl.logger.Warnw("unable to get dex service account", "namespace", ns, "name", DexServiceAccountName, "err", err)
	} else if sa != nil && strings.TrimSpace(sa.Annotations[AzureWorkloadIdentityClient]) != "" {
		status.ServiceAccountClientIdConfigured = true
	}

	deploy, err := clientset.AppsV1().Deployments(ns).Get(reqCtx, DexDeploymentName, metav1.GetOptions{})
	if err != nil {
		impl.logger.Warnw("unable to get dex deployment", "namespace", ns, "name", DexDeploymentName, "err", err)
	} else if deploy != nil {
		if strings.EqualFold(deploy.Spec.Template.Labels[AzureWorkloadIdentityUse], "true") {
			status.PodLabelConfigured = true
		}
		for _, c := range deploy.Spec.Template.Spec.Containers {
			if c.Name == "dex" || strings.Contains(c.Image, "dex") {
				status.DexImage = c.Image
				status.DexSupportsClientAssertion = dexImageSupportsClientAssertion(c.Image)
				break
			}
		}
	}

	status.WorkloadIdentityConfigured = status.ServiceAccountClientIdConfigured &&
		status.PodLabelConfigured &&
		status.DexSupportsClientAssertion
	return status, nil
}
