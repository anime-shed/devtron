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

package grafana

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/devtron-labs/devtron/pkg/attributes/bean"
	"io/ioutil"
	"net/http"
	"strconv"
	"strings"

	"github.com/caarlos0/env"
	"github.com/devtron-labs/devtron/internal/util"
	"github.com/devtron-labs/devtron/pkg/attributes"
	"go.uber.org/zap"
)

type GrafanaClientConfig struct {
	GrafanaUsername string `env:"GRAFANA_USERNAME" envDefault:"admin" description:"Username for grafana "`
	GrafanaPassword string `env:"GRAFANA_PASSWORD" envDefault:"prom-operator" description:"Password for grafana dashboard"`
	GrafanaOrgId    int    `env:"GRAFANA_ORG_ID" envDefault:"2" description:"Org ID for grafana for application metrics"`
	DestinationURL  string `env:"GRAFANA_URL" envDefault:"" description:"Host URL for the grafana dashboard"`
}

const PromDatasource = "/api/datasources"
const AddPromDatasource = "/api/datasources"
const DeletePromDatasource = "/api/datasources/%d"
const UpdatePromDatasource = "/api/datasources/%d"
const DatasourceByUid = "/api/datasources/uid/%s"
const GetPromDatasource = "/api/datasources/%d"
const GrafanaPath = "/grafana"

func GetGrafanaClientConfig() (*GrafanaClientConfig, error) {
	cfg := &GrafanaClientConfig{}
	err := env.Parse(cfg)
	if err != nil {
		return nil, errors.New("could not get grafana service url")
	}
	return cfg, err
}

type GrafanaClient interface {
	GetAllDatasource() ([]*GetPrometheusDatasourceResponse, error)
	CreateDatasource(createDatasourceRequest CreateDatasourceRequest) (*DatasourceResponse, error)
	GetDatasource(datasourceId int) (*GetPrometheusDatasourceResponse, error)
	UpdateDatasource(updateDatasourceRequest UpdateDatasourceRequest, datasourceId int) (*DatasourceResponse, error)
}

type StatusCode int

func (code StatusCode) IsSuccess() bool {
	return code >= 200 && code <= 299
}

type DatasourceResponse struct {
	Id      int    `json:"id"`
	Message string `json:"message"`
	Name    string `json:"name"`
}

type UpdateDatasourceRequest struct {
	Id                int              `json:"id"`
	OrgId             int              `json:"orgId"`
	Name              string           `json:"name"`
	Type              string           `json:"type"`
	TypeLogoUrl       string           `json:"typeLogoUrl"`
	Access            string           `json:"access"`
	Url               string           `json:"url"`
	Password          string           `json:"password"`
	User              string           `json:"user"`
	Database          string           `json:"database"`
	BasicAuth         bool             `json:"basicAuth"`
	BasicAuthUser     string           `json:"basicAuthUser"`
	BasicAuthPassword string           `json:"basicAuthPassword"`
	WithCredentials   bool             `json:"withCredentials"`
	IsDefault         bool             `json:"isDefault"`
	JsonData          JsonData         `json:"jsonData"`
	SecureJsonFields  SecureJsonFields `json:"secureJsonFields"`
	Version           *int             `json:"version"`
	ReadOnly          bool             `json:"readOnly"`
	BasicAuthPayload  `json:",inline"`
}

type SecureJsonFields struct {
}

type JsonData struct {
	HttpMethod    string   `json:"httpMethod,omitempty"`
	KeepCookies   []string `json:"keepCookies,omitempty"`
	AuthType      string   `json:"authType,omitempty"`
	DefaultRegion string   `json:"defaultRegion,omitempty"`
	TlsAuth       bool     `json:"tlsAuth"`
}

type GetPrometheusDatasourceResponse struct {
	Id                int              `json:"id"`
	Uid               string           `json:"uid"`
	OrgId             int              `json:"orgId"`
	Name              string           `json:"name"`
	Type              string           `json:"type"`
	TypeLogoUrl       string           `json:"typeLogoUrl"`
	Access            string           `json:"access"`
	Url               string           `json:"url"`
	Password          string           `json:"password"`
	User              string           `json:"user"`
	Database          string           `json:"database"`
	BasicAuth         bool             `json:"basicAuth"`
	BasicAuthUser     string           `json:"basicAuthUser"`
	BasicAuthPassword string           `json:"basicAuthPassword"`
	WithCredentials   bool             `json:"withCredentials"`
	IsDefault         bool             `json:"isDefault"`
	JsonData          JsonData         `json:"jsonData"`
	SecureJsonFields  SecureJsonFields `json:"secureJsonFields"`
	Version           *int             `json:"version"`
	ReadOnly          bool             `json:"readOnly"`
}

type CreateDatasourceRequest struct {
	Name             string `json:"name"`
	Type             string `json:"type"`
	Url              string `json:"url"`
	Access           string `json:"access"`
	BasicAuth        bool   `json:"basicAuth"`
	BasicAuthPayload `json:",inline"`
}

type BasicAuthPayload struct {
	BasicAuthUser     string          `json:"basicAuthUser,omitempty"`
	BasicAuthPassword string          `json:"basicAuthPassword,omitempty"`
	SecureJsonData    *SecureJsonData `json:"secureJsonData,omitempty"`
	JsonData          *JsonData       `json:"jsonData,omitempty"`
}

type SecureJsonData struct {
	BasicAuthPassword string `json:"basicAuthPassword,omitempty"`
	TlsClientCert     string `json:"tlsClientCert,omitempty"`
	TlsClientKey      string `json:"tlsClientKey,omitempty"`
}

type GrafanaClientImpl struct {
	logger            *zap.SugaredLogger
	client            *http.Client
	config            *GrafanaClientConfig
	attributesService attributes.AttributesService
}

func NewGrafanaClientImpl(logger *zap.SugaredLogger, client *http.Client, config *GrafanaClientConfig, attributesService attributes.AttributesService) *GrafanaClientImpl {
	return &GrafanaClientImpl{logger: logger, client: client, config: config, attributesService: attributesService}
}

func (impl *GrafanaClientImpl) getBaseURL() (string, error) {
	if impl.config.DestinationURL == "" {
		hostUrl, err := impl.attributesService.GetByKey(bean.HostUrlKey)
		if err != nil {
			return "", err
		}
		if hostUrl == nil || hostUrl.Value == "" {
			return "", errors.New("grafana destination url is not configured")
		}
		baseURL := strings.TrimSuffix(hostUrl.Value, "/")
		if !strings.HasSuffix(baseURL, GrafanaPath) {
			baseURL += GrafanaPath
		}
		impl.config.DestinationURL = baseURL
	}
	return strings.TrimSuffix(impl.config.DestinationURL, "/"), nil
}

func (impl *GrafanaClientImpl) newRequest(method, path string, body []byte) (*http.Request, error) {
	baseURL, err := impl.getBaseURL()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(method, baseURL+path, bytes.NewBuffer(body))
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(impl.config.GrafanaUsername, impl.config.GrafanaPassword)
	req.Header.Set("X-Grafana-Org-Id", strconv.Itoa(impl.config.GrafanaOrgId))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, nil
}

func (impl *GrafanaClientImpl) executeRequest(req *http.Request) (StatusCode, []byte, error) {
	resp, err := impl.client.Do(req)
	if err != nil {
		impl.logger.Errorw("error in grafana communication", "err", err)
		return 0, nil, err
	}
	defer resp.Body.Close()
	resBody, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		impl.logger.Errorw("error reading grafana response", "err", err)
		return 0, nil, err
	}
	return StatusCode(resp.StatusCode), resBody, nil
}

func (impl *GrafanaClientImpl) GetAllDatasource() ([]*GetPrometheusDatasourceResponse, error) {
	req, err := impl.newRequest(http.MethodGet, PromDatasource, nil)
	if err != nil {
		impl.logger.Errorw("error while fetching data source", "err", err)
		return nil, err
	}
	status, resBody, err := impl.executeRequest(req)
	if err != nil {
		return nil, err
	}
	var apiRes []*GetPrometheusDatasourceResponse
	if status.IsSuccess() {
		if err = json.Unmarshal(resBody, &apiRes); err != nil {
			impl.logger.Errorw("error in grafana resp unmarshalling ", "err", err)
			return nil, err
		}
	} else {
		impl.logger.Errorw("api err in grafana communication", "status", status, "res", string(resBody))
		return nil, fmt.Errorf("res not success in grafana communication, Statuscode: %d ,response body: %s", status, string(resBody))
	}

	impl.logger.Debugw("grafana resp", "body", apiRes)
	return apiRes, nil
}

func (impl *GrafanaClientImpl) GetDatasource(datasourceId int) (*GetPrometheusDatasourceResponse, error) {
	datasources, err := impl.GetAllDatasource()
	if err != nil {
		return nil, err
	}
	for _, datasource := range datasources {
		if datasource != nil && datasource.Id == datasourceId {
			return datasource, nil
		}
	}
	return nil, fmt.Errorf("grafana datasource with id %d not found", datasourceId)
}

func (impl *GrafanaClientImpl) UpdateDatasource(updateDatasourceRequest UpdateDatasourceRequest, datasourceId int) (*DatasourceResponse, error) {
	updateDatasourceRequest.OrgId = impl.config.GrafanaOrgId
	body, err := json.Marshal(updateDatasourceRequest)
	if err != nil {
		impl.logger.Errorw("error while marshaling request ", "err", err)
		return nil, err
	}
	datasource, err := impl.GetDatasource(datasourceId)
	if err != nil {
		return nil, err
	}
	path := fmt.Sprintf(UpdatePromDatasource, datasourceId)
	if datasource.Uid != "" {
		path = fmt.Sprintf(DatasourceByUid, datasource.Uid)
	}
	req, err := impl.newRequest(http.MethodPut, path, body)
	if err != nil {
		impl.logger.Errorw("error while updating data source", "err", err)
		return nil, err
	}
	status, resBody, err := impl.executeRequest(req)
	if err != nil {
		return nil, err
	}
	apiRes := &DatasourceResponse{}
	if status.IsSuccess() {
		if err = json.Unmarshal(resBody, apiRes); err != nil {
			impl.logger.Errorw("error in grafana resp unmarshalling ", "err", err)
			return nil, err
		}
	} else {
		impl.logger.Errorw("api err in grafana communication", "status", status, "res", string(resBody))
		return nil, fmt.Errorf("res not success in grafana communication, Statuscode: %d ,response body: %s", status, string(resBody))
	}

	impl.logger.Debugw("grafana resp", "body", apiRes)
	return apiRes, nil
}

func (impl *GrafanaClientImpl) deleteDatasource(updateDatasourceRequest CreateDatasourceRequest, datasourceId int) (*DatasourceResponse, error) {
	body, err := json.Marshal(updateDatasourceRequest)
	if err != nil {
		impl.logger.Errorw("error while marshaling request ", "err", err)
		return nil, err
	}
	datasource, err := impl.GetDatasource(datasourceId)
	if err != nil {
		return nil, err
	}
	path := fmt.Sprintf(DeletePromDatasource, datasourceId)
	if datasource.Uid != "" {
		path = fmt.Sprintf(DatasourceByUid, datasource.Uid)
	}
	req, err := impl.newRequest(http.MethodDelete, path, body)
	if err != nil {
		impl.logger.Errorw("error while deleting data source", "err", err)
		return nil, err
	}
	status, resBody, err := impl.executeRequest(req)
	if err != nil {
		return nil, err
	}
	apiRes := &DatasourceResponse{}
	if status.IsSuccess() {
		if err = json.Unmarshal(resBody, apiRes); err != nil {
			impl.logger.Errorw("error in grafana resp unmarshalling ", "err", err)
			return nil, err
		}
	} else {
		impl.logger.Errorw("api err in grafana communication", "status", status, "res", string(resBody))
		return nil, fmt.Errorf("res not success in grafana communication, code: %d ,response body: %s", status, string(resBody))
	}

	impl.logger.Debugw("grafana resp", "body", apiRes)
	return apiRes, nil
}

func (impl *GrafanaClientImpl) CreateDatasource(createDatasourceRequest CreateDatasourceRequest) (*DatasourceResponse, error) {
	body, err := json.Marshal(createDatasourceRequest)
	if err != nil {
		impl.logger.Errorw("error while marshaling request ", "err", err)
		return nil, err
	}
	req, err := impl.newRequest(http.MethodPost, AddPromDatasource, body)
	if err != nil {
		impl.logger.Errorw("error while creating http request", "err", err)
		return nil, err
	}
	status, resBody, err := impl.executeRequest(req)
	if err != nil {
		return nil, err
	}
	apiRes := &DatasourceResponse{}
	if status.IsSuccess() {
		if err = json.Unmarshal(resBody, apiRes); err != nil {
			impl.logger.Errorw("error in grafana resp unmarshalling ", "err", err)
			return nil, err
		}
	} else {
		impl.logger.Errorw("api err in grafana communication", "status", status, "res", string(resBody))
		err = &util.ApiError{Code: strconv.Itoa(int(status)), UserMessage: "Data source with same name already exists", InternalMessage: string(resBody)}
		return nil, err
	}

	impl.logger.Debugw("grafana resp", "body", apiRes)
	return apiRes, nil
}
