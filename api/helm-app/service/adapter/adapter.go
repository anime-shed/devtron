package adapter

import (
	"context"
	"github.com/devtron-labs/common-lib/utils/k8s/commonBean"
	"github.com/devtron-labs/devtron/api/helm-app/gRPC"
	"github.com/devtron-labs/devtron/pkg/cluster/bean"
	"github.com/devtron-labs/devtron/pkg/k8s/azureAuth"
)

func ConvertClusterBeanToClusterConfig(clusterBean *bean.ClusterBean) *gRPC.ClusterConfig {
	token, err := azureAuth.ResolveRuntimeToken(context.Background(), clusterBean.Config, nil)
	if err != nil {
		token = clusterBean.Config[commonBean.BearerToken]
	}
	config := &gRPC.ClusterConfig{
		ApiServerUrl:          clusterBean.ServerUrl,
		Token:                 token,
		ClusterId:             int32(clusterBean.Id),
		ClusterName:           clusterBean.ClusterName,
		InsecureSkipTLSVerify: clusterBean.InsecureSkipTLSVerify,
	}

	if clusterBean.InsecureSkipTLSVerify == false {
		config.KeyData = clusterBean.Config[commonBean.TlsKey]
		config.CertData = clusterBean.Config[commonBean.CertData]
		config.CaData = clusterBean.Config[commonBean.CertificateAuthorityData]
	}
	return config
}
