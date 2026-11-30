/*
 * Copyright (c) 2024. Devtron Inc.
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

package module

import (
	"testing"

	"github.com/devtron-labs/devtron/pkg/module/bean"
	moduleRepo "github.com/devtron-labs/devtron/pkg/module/repo"
	serverEnvConfig "github.com/devtron-labs/devtron/pkg/server/config"
	serverDataStore "github.com/devtron-labs/devtron/pkg/server/store"
	"github.com/go-pg/pg"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeModuleRepository struct {
	moduleRepo.ModuleRepository
	modules map[string]*moduleRepo.Module
}

func newFakeModuleRepository(modules ...*moduleRepo.Module) *fakeModuleRepository {
	repository := &fakeModuleRepository{modules: make(map[string]*moduleRepo.Module)}
	for _, module := range modules {
		repository.modules[module.Name] = module
	}
	return repository
}

func (repository *fakeModuleRepository) FindOne(name string) (*moduleRepo.Module, error) {
	module, ok := repository.modules[name]
	if !ok {
		return nil, pg.ErrNoRows
	}
	return module, nil
}

func (repository *fakeModuleRepository) Save(module *moduleRepo.Module) error {
	repository.modules[module.Name] = module
	return nil
}

func (repository *fakeModuleRepository) Update(module *moduleRepo.Module) error {
	repository.modules[module.Name] = module
	return nil
}

func TestReconcileInstalledModules(t *testing.T) {
	t.Run("marks an existing notInstalled module as installed", func(t *testing.T) {
		repository := newFakeModuleRepository(&moduleRepo.Module{
			Name:    bean.ModuleNameMonitoringGrafana,
			Version: "v2.2.0",
			Status:  bean.ModuleStatusNotInstalled,
		})
		service := &ModuleCacheServiceImpl{
			moduleEnvConfig:  &bean.ModuleEnvConfig{InstalledModules: []string{bean.ModuleNameMonitoringGrafana}},
			serverDataStore:  &serverDataStore.ServerDataStore{CurrentVersion: "v1.1.0"},
			moduleRepository: repository,
		}

		err := service.reconcileInstalledModules()

		require.NoError(t, err)
		assert.Equal(t, bean.ModuleStatusInstalled, repository.modules[bean.ModuleNameMonitoringGrafana].Status)
		assert.Equal(t, "v2.2.0", repository.modules[bean.ModuleNameMonitoringGrafana].Version)
	})

	t.Run("inserts a missing module as installed", func(t *testing.T) {
		repository := newFakeModuleRepository()
		service := &ModuleCacheServiceImpl{
			moduleEnvConfig:  &bean.ModuleEnvConfig{InstalledModules: []string{bean.ModuleNameMonitoringGrafana}},
			serverDataStore:  &serverDataStore.ServerDataStore{CurrentVersion: "v1.1.0"},
			moduleRepository: repository,
		}

		err := service.reconcileInstalledModules()

		require.NoError(t, err)
		require.Contains(t, repository.modules, bean.ModuleNameMonitoringGrafana)
		assert.Equal(t, bean.ModuleStatusInstalled, repository.modules[bean.ModuleNameMonitoringGrafana].Status)
		assert.Equal(t, "v1.1.0", repository.modules[bean.ModuleNameMonitoringGrafana].Version)
	})

	t.Run("does not interrupt an active installation", func(t *testing.T) {
		repository := newFakeModuleRepository(&moduleRepo.Module{
			Name:   bean.ModuleNameMonitoringGrafana,
			Status: bean.ModuleStatusInstalling,
		})
		service := &ModuleCacheServiceImpl{
			moduleEnvConfig:  &bean.ModuleEnvConfig{InstalledModules: []string{bean.ModuleNameMonitoringGrafana}},
			serverDataStore:  &serverDataStore.ServerDataStore{CurrentVersion: "v1.1.0"},
			moduleRepository: repository,
		}

		err := service.reconcileInstalledModules()

		require.NoError(t, err)
		assert.Equal(t, bean.ModuleStatusInstalling, repository.modules[bean.ModuleNameMonitoringGrafana].Status)
	})

	t.Run("does not reconcile cicd through the generic module path when self update is enabled", func(t *testing.T) {
		repository := newFakeModuleRepository(&moduleRepo.Module{
			Name:   bean.ModuleNameCiCd,
			Status: bean.ModuleStatusNotInstalled,
		})
		service := &ModuleCacheServiceImpl{
			moduleEnvConfig:  &bean.ModuleEnvConfig{InstalledModules: []string{bean.ModuleNameCiCd}},
			serverEnvConfig:  &serverEnvConfig.ServerEnvConfig{DevtronSelfUpdateEnabled: true},
			serverDataStore:  &serverDataStore.ServerDataStore{CurrentVersion: "v1.1.0"},
			moduleRepository: repository,
		}

		err := service.reconcileInstalledModules()

		require.NoError(t, err)
		assert.Equal(t, bean.ModuleStatusNotInstalled, repository.modules[bean.ModuleNameCiCd].Status)
	})

	t.Run("reconciles externally managed cicd installation", func(t *testing.T) {
		repository := newFakeModuleRepository(&moduleRepo.Module{
			Name:   bean.ModuleNameCiCd,
			Status: bean.ModuleStatusNotInstalled,
		})
		service := &ModuleCacheServiceImpl{
			moduleEnvConfig:  &bean.ModuleEnvConfig{InstalledModules: []string{bean.ModuleNameCiCd}},
			serverEnvConfig:  &serverEnvConfig.ServerEnvConfig{DevtronSelfUpdateEnabled: false},
			serverDataStore:  &serverDataStore.ServerDataStore{CurrentVersion: "v1.2.0"},
			moduleRepository: repository,
		}

		err := service.reconcileInstalledModules()

		require.NoError(t, err)
		assert.Equal(t, bean.ModuleStatusInstalled, repository.modules[bean.ModuleNameCiCd].Status)
	})
}
