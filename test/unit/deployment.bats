#!/usr/bin/env bats

#
# Copyright (c) HashiCorp, Inc.
# SPDX-License-Identifier: BUSL-1.1
#

load _helpers

#--------------------------------------------------------------------
# replicas

@test "controller/Deployment: replicas defaults to 1" {
  cd `chart_dir`
  local actual
  actual=$(helm template \
  -s templates/deployment.yaml  \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") .spec.replicas' | tee /dev/stderr)
  [ "${actual}" = "1" ]
}

@test "controller/Deployment: replicas can be set" {
  cd `chart_dir`
  local actual
  actual=$(helm template \
  -s templates/deployment.yaml  \
  --set 'controller.replicas=2' \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") .spec.replicas' | tee /dev/stderr)
  [ "${actual}" = "2" ]
}

#--------------------------------------------------------------------
# resources

@test "controller/Deployment: default resources for kubeRbacProxy" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "kube-rbac-proxy") | .resources' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '.requests.cpu' | tee /dev/stderr)
  [ "${actual}" = "5m" ]
  actual=$(echo "$object" | yq '.requests.memory' | tee /dev/stderr)
  [ "${actual}" = "64Mi" ]
  actual=$(echo "$object" | yq '.limits.cpu' | tee /dev/stderr)
  [ "${actual}" = "500m" ]
  actual=$(echo "$object" | yq '.limits.memory' | tee /dev/stderr)
  [ "${actual}" = "128Mi" ]
}

@test "controller/Deployment: can set resources for kubeRbacProxy" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  --set 'controller.kubeRbacProxy.resources.requests.memory=100Mi' \
  --set 'controller.kubeRbacProxy.resources.requests.cpu=100m' \
  --set 'controller.kubeRbacProxy.resources.limits.memory=200Mi' \
  --set 'controller.kubeRbacProxy.resources.limits.cpu=200m' \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "kube-rbac-proxy") | .resources' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '.requests.cpu' | tee /dev/stderr)
  [ "${actual}" = "100m" ]
  actual=$(echo "$object" | yq '.requests.memory' | tee /dev/stderr)
  [ "${actual}" = "100Mi" ]
  actual=$(echo "$object" | yq '.limits.cpu' | tee /dev/stderr)
  [ "${actual}" = "200m" ]
  actual=$(echo "$object" | yq '.limits.memory' | tee /dev/stderr)
  [ "${actual}" = "200Mi" ]
}

@test "controller/Deployment: default resources for controller and job" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  . | tee /dev/stderr |
  yq '.' | tee /dev/stderr)

  local controller=$(echo "$object" | yq '.spec.template.spec.containers[] | select(.name == "manager") | .resources' | tee /dev/stderr)
  local job=$(echo "$object" | yq '.spec.template.spec.containers[] | select(.name == "pre-delete-controller-cleanup") | .resources' | tee /dev/stderr)

  local actual
  actual=$(echo "$controller" | yq '.requests.cpu' | tee /dev/stderr)
  [ "${actual}" = "10m" ]
  actual=$(echo "$controller" | yq '.requests.memory' | tee /dev/stderr)
  [ "${actual}" = "64Mi" ]
  actual=$(echo "$controller" | yq '.limits.cpu' | tee /dev/stderr)
  [ "${actual}" = "500m" ]
  actual=$(echo "$controller" | yq '.limits.memory' | tee /dev/stderr)
  [ "${actual}" = "128Mi" ]
  actual=$(echo "$job" | yq '.requests.cpu' | tee /dev/stderr)
  [ "${actual}" = "10m" ]
  actual=$(echo "$job" | yq '.requests.memory' | tee /dev/stderr)
  [ "${actual}" = "64Mi" ]
  actual=$(echo "$job" | yq '.limits.cpu' | tee /dev/stderr)
  [ "${actual}" = "500m" ]
  actual=$(echo "$job" | yq '.limits.memory' | tee /dev/stderr)
  [ "${actual}" = "128Mi" ]
}

@test "controller/Deployment: can set resources for controller" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  --set 'controller.manager.resources.requests.memory=100Mi' \
  --set 'controller.manager.resources.requests.cpu=100m' \
  --set 'controller.manager.resources.limits.memory=200Mi' \
  --set 'controller.manager.resources.limits.cpu=200m' \
  --set 'hooks.resources.requests.memory=256Mi' \
  --set 'hooks.resources.requests.cpu=200m' \
  --set 'hooks.resources.limits.memory=400Mi' \
  --set 'hooks.resources.limits.cpu=400m' \
  . | tee /dev/stderr |
  yq '.' | tee /dev/stderr)

  local controller
  controller=$(echo "$object" | yq '.spec.template.spec.containers[] | select(.name == "manager") | .resources' | tee /dev/stderr)
  local jobs
  job=$(echo "$object" | yq '.spec.template.spec.containers[] | select(.name == "pre-delete-controller-cleanup") | .resources' | tee /dev/stderr)

  local actual
  actual=$(echo "$controller" | yq '.requests.cpu' | tee /dev/stderr)
  [ "${actual}" = "100m" ]
  actual=$(echo "$controller" | yq '.requests.memory' | tee /dev/stderr)
  [ "${actual}" = "100Mi" ]
  actual=$(echo "$controller" | yq '.limits.cpu' | tee /dev/stderr)
  [ "${actual}" = "200m" ]
  actual=$(echo "$controller" | yq '.limits.memory' | tee /dev/stderr)
  [ "${actual}" = "200Mi" ]

  actual=$(echo "$job" | yq '.requests.cpu' | tee /dev/stderr)
  [ "${actual}" = "200m" ]
  actual=$(echo "$job" | yq '.requests.memory' | tee /dev/stderr)
  [ "${actual}" = "256Mi" ]
  actual=$(echo "$job" | yq '.limits.cpu' | tee /dev/stderr)
  [ "${actual}" = "400m" ]
  actual=$(echo "$job" | yq '.limits.memory' | tee /dev/stderr)
  [ "${actual}" = "400Mi" ]
}

#--------------------------------------------------------------------
# clientCache

@test "controller/Deployment: clientCache not set by default" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq 'contains(["--client-cache"])' | tee /dev/stderr)
  [ "${actual}" = "false" ]
}

@test "controller/Deployment: clientCache settings can be set" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  --set 'controller.manager.clientCache.cacheSize=22' \
  --set 'controller.manager.clientCache.persistenceModel=direct-encrypted' \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq 'contains(["--client-cache-size=22", "--client-cache-persistence-model=direct-encrypted"])' | tee /dev/stderr)
  [ "${actual}" = "true" ]
}

@test "controller/Deployment: clientCache.numLocks unset" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq 'contains(["--client-cache-num-locks"])' | tee /dev/stderr)
  [ "${actual}" = "false" ]
}

@test "controller/Deployment: clientCache.numLocks can be set" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  --set 'controller.manager.clientCache.numLocks=500' \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq 'contains(["--client-cache-num-locks=500"])' | tee /dev/stderr)
  [ "${actual}" = "true" ]
}

@test "controller/Deployment: clientCache.numLocks set to zero" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  --set 'controller.manager.clientCache.numLocks=0' \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq 'contains(["--client-cache-num-locks=0"])' | tee /dev/stderr)
  [ "${actual}" = "true" ]
}

@test "controller/Deployment: clientCache.numLocks set to negative value" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  --set 'controller.manager.clientCache.numLocks=-1' \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq 'contains(["--client-cache-num-locks=-1"])' | tee /dev/stderr)
  [ "${actual}" = "true" ]
}

#--------------------------------------------------------------------
# maxConcurrentReconciles

@test "controller/Deployment: maxConcurrentReconciles not set by default" {
  cd `chart_dir`
  local object
  object=$(helm template \
   -s templates/deployment.yaml  \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq 'contains(["--max-concurrent-reconciles"])' | tee /dev/stderr)
  [ "${actual}" = "false" ]
}

@test "controller/Deployment: maxConcurrentReconciles can be set" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  --set 'controller.manager.maxConcurrentReconciles=5' \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq 'contains(["--max-concurrent-reconciles=5"])' | tee /dev/stderr)
  [ "${actual}" = "true" ]
}

# podSecurityContext
@test "controller/Deployment: controller.podSecurityContext set by default" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  . | tee /dev/stderr |
  yq '.spec.template.spec.securityContext' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq 'select(documentIndex == 1) | length' | tee /dev/stderr)
  [ "${actual}" = "1" ]
  actual=$(echo "$object" | yq 'select(documentIndex == 1) | .runAsNonRoot' | tee /dev/stderr)
  [ "${actual}" = "true" ]

  actual=$(echo "$object" | yq 'select(documentIndex == 2) | length' | tee /dev/stderr)
  [ "${actual}" = "1" ]
  actual=$(echo "$object" | yq 'select(documentIndex == 2) | .runAsNonRoot' | tee /dev/stderr)
  [ "${actual}" = "true" ]
}

@test "controller/Deployment: controller.podSecurityContext can be set" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  --set 'controller.podSecurityContext.runAsGroup=2000' \
  --set 'controller.podSecurityContext.runAsUser=2000' \
  . | tee /dev/stderr |
  yq '.spec.template.spec.securityContext' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq 'select(documentIndex == 1) | length' | tee /dev/stderr)
  [ "${actual}" = "3" ]
  actual=$(echo "$object" | yq 'select(documentIndex == 1) | .runAsGroup' | tee /dev/stderr)
  [ "${actual}" = '2000' ]
  actual=$(echo "$object" | yq 'select(documentIndex == 1) | .runAsUser'| tee /dev/stderr)
  [ "${actual}" = '2000' ]

  actual=$(echo "$object" | yq 'select(documentIndex == 2) | length' | tee /dev/stderr)
  [ "${actual}" = "3" ]
  actual=$(echo "$object" | yq 'select(documentIndex == 2) | .runAsGroup' | tee /dev/stderr)
  [ "${actual}" = '2000' ]
  actual=$(echo "$object" | yq 'select(documentIndex == 2) | .runAsUser'| tee /dev/stderr)
  [ "${actual}" = '2000' ]
}

# securityContext
@test "controller/Deployment: controller.{manager,kube-rbac-proxy}.securityContext set by default" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  . | tee /dev/stderr |
  yq '.spec.template.spec' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq 'select(documentIndex == 1) | .containers[0].securityContext.allowPrivilegeEscalation' | tee /dev/stderr)
  [ "${actual}" = "false" ]

  actual=$(echo "$object" | yq 'select(documentIndex == 1) | .containers[1].securityContext.allowPrivilegeEscalation' | tee /dev/stderr)
  [ "${actual}" = "false" ]

  local actual
  actual=$(echo "$object" | yq 'select(documentIndex == 2) | .containers[0].securityContext.allowPrivilegeEscalation' | tee /dev/stderr)
  [ "${actual}" = "false" ]
}

@test "controller/Deployment: controller.{manager,kube-rbac-proxy}.securityContext can be set" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  --set 'controller.securityContext.allowPrivilegeEscalation=true' \
  . | tee /dev/stderr |
  yq '.spec.template.spec' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq 'select(documentIndex == 1) | .containers[0].securityContext | length' | tee /dev/stderr)
  [ "${actual}" = "1" ]
  actual=$(echo "$object" | yq 'select(documentIndex == 1) | .containers[1].securityContext | length' | tee /dev/stderr)
  [ "${actual}" = "1" ]
  actual=$(echo "$object" | yq 'select(documentIndex == 1) | .containers[0].securityContext.allowPrivilegeEscalation' | tee /dev/stderr)
  [ "${actual}" = 'true' ]
  actual=$(echo "$object" | yq 'select(documentIndex == 1) | .containers[1].securityContext.allowPrivilegeEscalation'| tee /dev/stderr)
  [ "${actual}" = 'true' ]

  actual=$(echo "$object" | yq 'select(documentIndex == 2) | .containers[0].securityContext | length' | tee /dev/stderr)
  [ "${actual}" = "1" ]
  actual=$(echo "$object" | yq 'select(documentIndex == 2) | .containers[0].securityContext.allowPrivilegeEscalation' | tee /dev/stderr)
  [ "${actual}" = 'true' ]
}

# kubernetesClusterDomain
@test "controller/Deployment: controller.kubernetesClusterDomain not set by default" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  . | tee /dev/stderr |
  yq '.spec.template.spec | select(documentIndex == 1)' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '.containers[0].env | map(select(.name == "KUBERNETES_CLUSTER_DOMAIN")) | .[] .value' | tee /dev/stderr)
  [ "${actual}" = "cluster.local" ]

  actual=$(echo "$object" | yq '.containers[1].env | map(select(.name == "KUBERNETES_CLUSTER_DOMAIN")) | .[] .value' | tee /dev/stderr)
  [ "${actual}" = "cluster.local" ]
}

@test "controller/Deployment: controller.kubernetesClusterDomain can be set" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  --set 'controller.kubernetesClusterDomain=foo.bar' \
  . | tee /dev/stderr |
  yq '.spec.template.spec | select(documentIndex == 1)' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '.containers[0].env | map(select(.name == "KUBERNETES_CLUSTER_DOMAIN")) | .[] .value' | tee /dev/stderr)
  [ "${actual}" = "foo.bar" ]

  actual=$(echo "$object" | yq '.containers[1].env | map(select(.name == "KUBERNETES_CLUSTER_DOMAIN")) | .[] .value' | tee /dev/stderr)
  [ "${actual}" = "foo.bar" ]
}

#--------------------------------------------------------------------
# annotations

@test "controller/Deployment: annotations not set by default" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  . | tee /dev/stderr |
  yq '.spec.template.metadata.annotations | select(documentIndex == 1)' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "1" ]
  actual=$(echo "$object" | yq '."kubectl.kubernetes.io/default-container"' | tee /dev/stderr)
  [ "${actual}" = "manager" ]
}

@test "controller/Deployment: annotations can be set" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  --set 'controller.annotations.annot1=value1' \
  --set 'controller.annotations.annot2=value2' \
  . | tee /dev/stderr |
  yq '.spec.template.metadata.annotations | select(documentIndex == 1)' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "3" ]
  actual=$(echo "$object" | yq '."kubectl.kubernetes.io/default-container"' | tee /dev/stderr)
  [ "${actual}" = 'manager' ]
  actual=$(echo "$object" | yq '.annot1' | tee /dev/stderr)
  [ "${actual}" = 'value1' ]
  actual=$(echo "$object" | yq '.annot2'| tee /dev/stderr)
  [ "${actual}" = 'value2' ]
}

#--------------------------------------------------------------------
# controller.imagePullSecrets

@test "controller/Deployment: no image pull secrets by default" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  . | tee /dev/stderr |
  yq '. | select(documentIndex == 0)' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" |
  yq -r '.imagePullSecrets | length > 0' | tee /dev/stderr)
  [ "${actual}" = "false" ]
}

@test "controller/Deployment: Custom imagePullSecrets - string array" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  --set 'controller.imagePullSecrets[0]=foo' \
  --set 'controller.imagePullSecrets[1]=bar' \
  . | tee /dev/stderr |
  yq '. | select(documentIndex == 0)' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" |
  yq -r '.imagePullSecrets | length' | tee /dev/stderr)
  [ "${actual}" = "2" ]
  actual=$(echo "$object" |
  yq -r '.imagePullSecrets[0] | length' | tee /dev/stderr)
  [ "${actual}" = "1" ]
  actual=$(echo "$object" |
  yq -r '.imagePullSecrets[1] | length' | tee /dev/stderr)
  [ "${actual}" = "1" ]
  actual=$(echo "$object" |
   yq -r '.imagePullSecrets[0].name' | tee /dev/stderr)
  [ "${actual}" = "foo" ]
  actual=$(echo "$object" |
  yq -r '.imagePullSecrets[1].name' | tee /dev/stderr)
  [ "${actual}" = "bar" ]
}

@test "controller/Deployment: Custom imagePullSecrets - map" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  --set 'controller.imagePullSecrets[0].name=foo' \
  --set 'controller.imagePullSecrets[1].name=bar' \
  . | tee /dev/stderr |
  yq '. | select(documentIndex == 0)' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" |
  yq -r '.imagePullSecrets | length' | tee /dev/stderr)
  [ "${actual}" = "2" ]
  actual=$(echo "$object" |
  yq -r '.imagePullSecrets[0] | length' | tee /dev/stderr)
  [ "${actual}" = "1" ]
  actual=$(echo "$object" |
  yq -r '.imagePullSecrets[1] | length' | tee /dev/stderr)
  [ "${actual}" = "1" ]
  actual=$(echo "$object" |
   yq -r '.imagePullSecrets[0].name' | tee /dev/stderr)
  [ "${actual}" = "foo" ]
  actual=$(echo "$object" |
  yq -r '.imagePullSecrets[1].name' | tee /dev/stderr)
  [ "${actual}" = "bar" ]
}

#--------------------------------------------------------------------
# nodeSelector

@test "controller/Deployment: nodeSelector not set by default" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  . | tee /dev/stderr |
  yq '.spec.template.spec.nodeSelector | select(documentIndex == 1)' | tee /dev/stderr)

  [ "${object}" = null ]
}

@test "controller/Deployment: nodeSelector can be set" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  --set 'controller.nodeSelector.key1=value1' \
  --set 'controller.nodeSelector.key2=value2' \
  . | tee /dev/stderr |
  yq '.spec.template.spec.nodeSelector | select(documentIndex == 1)' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "2" ]
  actual=$(echo "$object" | yq '.key1' | tee /dev/stderr)
  [ "${actual}" = 'value1' ]
  actual=$(echo "$object" | yq '.key2' | tee /dev/stderr)
  [ "${actual}" = 'value2' ]
}

#--------------------------------------------------------------------
# tolerations

@test "controller/Deployment: tolerations not set by default" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  . | tee /dev/stderr |
  yq '.spec.template.spec.tolerations | select(documentIndex == 1)' | tee /dev/stderr)

  [ "${object}" = null ]
}

@test "controller/Deployment: tolerations can be set" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  --set 'controller.tolerations[0].key=key1' \
  --set 'controller.tolerations[0].operator=Equal' \
  --set 'controller.tolerations[0].value=value1' \
  . | tee /dev/stderr |
  yq '.spec.template.spec.tolerations | select(documentIndex == 1)' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = '1' ]
  actual=$(echo "$object" | yq '.[0] | length' | tee /dev/stderr)
  [ "${actual}" = '3' ]
  actual=$(echo "$object" | yq '.[0].key' | tee /dev/stderr)
  [ "${actual}" = 'key1' ]
  actual=$(echo "$object" | yq '.[0].operator' | tee /dev/stderr)
  [ "${actual}" = 'Equal' ]
  actual=$(echo "$object" | yq '.[0].value' | tee /dev/stderr)
  [ "${actual}" = 'value1' ]
}

#--------------------------------------------------------------------
# hostAliases

@test "controller/Deployment: hostAliases not set by default" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  . | tee /dev/stderr |
  yq '.spec.template.spec.hostAliases | select(documentIndex == 1)' | tee /dev/stderr)

  [ "${object}" = null ]
}

@test "controller/Deployment: hostAliases can be set" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  --set 'controller.hostAliases[0].ip=192.168.1.100' \
  --set 'controller.hostAliases[0].hostnames={vault.example.com}' \
  . | tee /dev/stderr |
  yq '.spec.template.spec.hostAliases | select(documentIndex == 1)' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = '1' ]
  actual=$(echo "$object" | yq '.[0] | length' | tee /dev/stderr)
  [ "${actual}" = '2' ]
  actual=$(echo "$object" | yq '.[0].ip' | tee /dev/stderr)
  [ "${actual}" = '192.168.1.100' ]
  actual=$(echo "$object" | yq '.[0].hostnames | length' | tee /dev/stderr)
  [ "${actual}" = '1' ]
  actual=$(echo "$object" | yq '.[0].hostnames[0]' | tee /dev/stderr)
  [ "${actual}" = 'vault.example.com' ]
}

#--------------------------------------------------------------------
# affinity

@test "controller/Deployment: affinity not set by default" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  . | tee /dev/stderr |
  yq '.spec.template.spec.affinity | select(documentIndex == 1)' | tee /dev/stderr)

  [ "${object}" = null ]
}

@test "controller/Deployment: affinity can be set" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  --set "controller.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchExpressions[0].key=topology.kubernetes.io/zone" \
  --set "controller.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchExpressions[0].operator=In" \
  --set "controller.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchExpressions[0].values={antarctica-east1,antarctica-west1}" \
  . | tee /dev/stderr |
  yq '.spec.template.spec.affinity | select(documentIndex == 1)' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = '1' ]
  actual=$(echo "$object" | yq '.nodeAffinity | length' | tee /dev/stderr)
  [ "${actual}" = '1' ]
  actual=$(echo "$object" | yq '.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution | length' | tee /dev/stderr)
  [ "${actual}" = '1' ]
  actual=$(echo "$object" | yq '.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms | length' | tee /dev/stderr)
  [ "${actual}" = '1' ]
  actual=$(echo "$object" | yq '.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0] | length' | tee /dev/stderr)
  [ "${actual}" = '1' ]
  actual=$(echo "$object" | yq '.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchExpressions | length' | tee /dev/stderr)
  [ "${actual}" = '1' ]
  actual=$(echo "$object" | yq '.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchExpressions[0] | length' | tee /dev/stderr)
  [ "${actual}" = '3' ]
  actual=$(echo "$object" | yq '.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchExpressions[0].key' | tee /dev/stderr)
  [ "${actual}" = 'topology.kubernetes.io/zone' ]
  actual=$(echo "$object" | yq '.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchExpressions[0].operator' | tee /dev/stderr)
  [ "${actual}" = 'In' ]
  actual=$(echo "$object" | yq '.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchExpressions[0].values | length' | tee /dev/stderr)
  [ "${actual}" = '2' ]
  actual=$(echo "$object" | yq '.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchExpressions[0].values[0]' | tee /dev/stderr)
  [ "${actual}" = 'antarctica-east1' ]
  actual=$(echo "$object" | yq '.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchExpressions[0].values[1]' | tee /dev/stderr)
  [ "${actual}" = 'antarctica-west1' ]
}

#--------------------------------------------------------------------
# extraEnv values

@test "controller/Deployment: extra env string aren't set by default" {
  cd `chart_dir`
  local object
  object=$(helm template  \
  -s templates/deployment.yaml  \
  . | tee /dev/stderr |  \
  yq '.spec.template.spec.containers[1].env | select(documentIndex == 1)' |  \
  tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = '3' ]
}

@test "controller/Deployment: extra env string values can be set" {
  cd `chart_dir`
  local object
  object=$(helm template  \
  -s templates/deployment.yaml  \
  --set 'controller.manager.extraEnv[0].name=HTTP_PROXY'  \
  --set 'controller.manager.extraEnv[0].value=http://proxy.example.com/'  \
  . | tee /dev/stderr |  \
  yq '.spec.template.spec.containers[1].env | select(documentIndex == 1)' |  \
  tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '.[3].name' | tee /dev/stderr)
  [ "${actual}" = 'HTTP_PROXY' ]
  actual=$(echo "$object" | yq '.[3].value' | tee /dev/stderr)
  [ "${actual}" = 'http://proxy.example.com/' ]
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = '4' ]
}

@test "controller/Deployment: extra env number values can be set" {
  cd `chart_dir`
  local object
  object=$(helm template  \
  -s templates/deployment.yaml  \
  --set 'controller.manager.extraEnv[0].name=RANDOM_PORT'  \
  --set 'controller.manager.extraEnv[0].value=42'  \
  . | tee /dev/stderr |  \
  yq '.spec.template.spec.containers[1].env | select(documentIndex == 1)' |  \
  tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '.[3].name' | tee /dev/stderr)
  [ "${actual}" = 'RANDOM_PORT' ]
  actual=$(echo "$object" | yq '.[3].value' | tee /dev/stderr)
  [ "${actual}" = '42' ]
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = '4' ]
}

@test "controller/Deployment: extra env values don't get double quoted" {
  cd `chart_dir`
  local object
  object=$(printf  \
  'controller: {manager: {extraEnv: [{name: QUOTED_ENV, value: "noquotesneeded"}]}}\n' |  \
  helm template -s templates/deployment.yaml --values /dev/stdin . |   \
  tee /dev/stderr |  \
  yq '.spec.template.spec.containers[1].env | select(documentIndex == 1)' |  \
  tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '.[3].name' | tee /dev/stderr)
  [ "${actual}" = 'QUOTED_ENV' ]
  actual=$(echo "$object" | yq '.[3].value' | tee /dev/stderr)
  [ "${actual}" = 'noquotesneeded' ]
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = '4' ]
}

@test "controller/Deployment: extra env values with white space" {
  cd `chart_dir`
  local object
  object=$(helm template  \
  -s templates/deployment.yaml  \
  --set 'controller.manager.extraEnv[0].name=WHITESPACE_WORKS'  \
  --set 'controller.manager.extraEnv[0].value=Hello World!'  \
  . | tee /dev/stderr |  \
  yq '.spec.template.spec.containers[1].env | select(documentIndex == 1)' |  \
  tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '.[3].name' | tee /dev/stderr)
  [ "${actual}" = 'WHITESPACE_WORKS' ]
  actual=$(echo "$object" | yq '.[3].value' | tee /dev/stderr)
  [ "${actual}" = 'Hello World!' ]
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = '4' ]
}

#--------------------------------------------------------------------
# extraLabels

@test "controller/Deployment: extraLabels not set by default" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") .spec.template.metadata | .labels' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "3" ]
}

@test "controller/Deployment: extraLabels can be set" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  --set 'controller.extraLabels.label1=value1' \
  --set 'controller.extraLabels.label2=value2' \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") .spec.template.metadata | .labels' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "5" ]
  actual=$(echo "$object" | yq '.label1' | tee /dev/stderr)
  [ "${actual}" = 'value1' ]
  actual=$(echo "$object" | yq '.label2'| tee /dev/stderr)
  [ "${actual}" = 'value2' ]
}

#--------------------------------------------------------------------
# extraArgs

@test "controller/Deployment: extraArgs not set by default" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "12" ]
}

#

@test "controller/Deployment: with extraArgs" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  --set 'controller.manager.extraArgs={--foo=baz,--bar=qux}'  \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "14" ]

  local actual
  actual=$(echo "$object" | yq '.[12]' | tee /dev/stderr)
  [ "${actual}" = "--foo=baz" ]
  local actual
  actual=$(echo "$object" | yq '.[13]' | tee /dev/stderr)
  [ "${actual}" = "--bar=qux" ]
}


#--------------------------------------------------------------------
# pre-delete-controller

@test "controller/Deployment: pre-delete-controller Job name is not truncated by default" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  . | tee /dev/stderr |
  yq 'select(.kind == "Job") | .metadata' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '.name' | tee /dev/stderr)
  [ "${actual}" = "pdcc-release-name-vault-secrets-operator" ]
}

@test "controller/Deployment: pre-delete-controller Job receives extra controller annotations" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  --set 'controller.annotations.testAnnotation=testValue' \
  . | tee /dev/stderr |
  yq 'select(.kind == "Job") | .metadata.annotations' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "3" ]
  actual=$(echo "$object" | yq '.testAnnotation' | tee /dev/stderr)
  [ "${actual}" = "testValue" ]
  actual=$(echo "$object" | yq '."helm.sh/hook"' | tee /dev/stderr)
  [ "${actual}" = "pre-delete" ]
  actual=$(echo "$object" | yq '."helm.sh/hook-delete-policy"' | tee /dev/stderr)
  [ "${actual}" = "hook-succeeded" ]

}

@test "controller/Deployment: pre-delete-controller Job name is truncated to 63 characters" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  --set fullnameOverride=abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz \
  . | tee /dev/stderr |
  yq 'select(.kind == "Job") | .metadata' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '.name' | tee /dev/stderr)
  [ "${actual}" = "pdcc-abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdef" ]
  [ "${#actual}" -eq 63 ]
}

#--------------------------------------------------------------------
# globalTransformationOptions

@test "controller/Deployment: globalTransformationOptions not set by default" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "12" ]
}

@test "controller/Deployment: with globalTransformationOptions.excludeRaw" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml \
    --set 'controller.manager.globalTransformationOptions.excludeRaw=true' \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "13" ]
  actual=$(echo "$object" | yq '.[3]' | tee /dev/stderr)
  [ "${actual}" = "--global-transformation-options=exclude-raw" ]
}

@test "controller/Deployment: with globalTransformationOptions.excludeRaw and extraArgs" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml \
  --set 'controller.manager.extraArgs={--foo=baz,--bar=qux}' \
  --set 'controller.manager.globalTransformationOptions.excludeRaw=true' \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "15" ]
  actual=$(echo "$object" | yq '.[3]' | tee /dev/stderr)
  [ "${actual}" = "--global-transformation-options=exclude-raw" ]
  actual=$(echo "$object" | yq '.[13]' | tee /dev/stderr)
  [ "${actual}" = "--foo=baz" ]
  actual=$(echo "$object" | yq '.[14]' | tee /dev/stderr)
  [ "${actual}" = "--bar=qux" ]
}

#--------------------------------------------------------------------
# globalVaultAuthOptions

@test "controller/Deployment: globalVaultAuthOptions defaults" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "12" ]
  actual=$(echo "$object" | yq '.[3]' | tee /dev/stderr)
  [ "${actual}" = "--global-vault-auth-options=allow-default-globals" ]
}

@test "controller/Deployment: with globalVaultAuthOptions.allowDefaultGlobals=false" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml \
  --set 'controller.manager.globalVaultAuthOptions.allowDefaultGlobals=false' \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "11" ]
}

@test "controller/Deployment: with backoffOnSecretSourceError defaults" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "12" ]
  actual=$(echo "$object" | yq '.[4]' | tee /dev/stderr)
  [ "${actual}" = "--backoff-initial-interval=5s" ]
  actual=$(echo "$object" | yq '.[5]' | tee /dev/stderr)
  [ "${actual}" = "--backoff-max-interval=60s" ]
  actual=$(echo "$object" | yq '.[6]' | tee /dev/stderr)
  [ "${actual}" = "--backoff-max-elapsed-time=0s" ]
  actual=$(echo "$object" | yq '.[7]' | tee /dev/stderr)
  [ "${actual}" = "--backoff-multiplier=1.50" ]
  actual=$(echo "$object" | yq '.[8]' | tee /dev/stderr)
  [ "${actual}" = "--backoff-randomization-factor=0.50" ]
  actual=$(echo "$object" | yq '.[9]' | tee /dev/stderr)
}

@test "controller/Deployment: with backoffOnSecretSourceError set" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml \
  --set 'controller.manager.backoffOnSecretSourceError.initialInterval=30s' \
  --set 'controller.manager.backoffOnSecretSourceError.maxInterval=300s' \
  --set 'controller.manager.backoffOnSecretSourceError.maxElapsedTime=24h' \
  --set 'controller.manager.backoffOnSecretSourceError.multiplier=2.5' \
  --set 'controller.manager.backoffOnSecretSourceError.randomizationFactor=3.7361' \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "12" ]
  actual=$(echo "$object" | yq '.[4]' | tee /dev/stderr)
  [ "${actual}" = "--backoff-initial-interval=30s" ]
  actual=$(echo "$object" | yq '.[5]' | tee /dev/stderr)
  [ "${actual}" = "--backoff-max-interval=300s" ]
  actual=$(echo "$object" | yq '.[6]' | tee /dev/stderr)
  [ "${actual}" = "--backoff-max-elapsed-time=24h" ]
  actual=$(echo "$object" | yq '.[7]' | tee /dev/stderr)
  [ "${actual}" = "--backoff-multiplier=2.50" ]
  actual=$(echo "$object" | yq '.[8]' | tee /dev/stderr)
  [ "${actual}" = "--backoff-randomization-factor=3.74" ]
}


#--------------------------------------------------------------------
# manager logging args
@test "controller/Deployment: manager logging defaults" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "12" ]
  actual=$(echo "$object" | yq '.[9]' | tee /dev/stderr)
  [ "${actual}" = "--zap-log-level=info" ]
  actual=$(echo "$object" | yq '.[10]' | tee /dev/stderr)
  [ "${actual}" = "--zap-time-encoding=rfc3339" ]
  actual=$(echo "$object" | yq '.[11]' | tee /dev/stderr)
  [ "${actual}" = "--zap-stacktrace-level=panic" ]
}

@test "controller/Deployment: manager logging set all" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml \
  --set 'controller.manager.logging.level=debug' \
  --set 'controller.manager.logging.timeEncoding=nanos' \
  --set 'controller.manager.logging.stacktraceLevel=error' \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "12" ]
  actual=$(echo "$object" | yq '.[9]' | tee /dev/stderr)
  [ "${actual}" = "--zap-log-level=debug" ]
  actual=$(echo "$object" | yq '.[10]' | tee /dev/stderr)
  [ "${actual}" = "--zap-time-encoding=nanos" ]
  actual=$(echo "$object" | yq '.[11]' | tee /dev/stderr)
  [ "${actual}" = "--zap-stacktrace-level=error" ]
}

@test "controller/Deployment: manager logging set custom log level debug-extended" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml \
  --set 'controller.manager.logging.level=debug-extended' \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "12" ]
  actual=$(echo "$object" | yq '.[9]' | tee /dev/stderr)
  [ "${actual}" = "--zap-log-level=5" ]
  actual=$(echo "$object" | yq '.[10]' | tee /dev/stderr)
  [ "${actual}" = "--zap-time-encoding=rfc3339" ]
  actual=$(echo "$object" | yq '.[11]' | tee /dev/stderr)
  [ "${actual}" = "--zap-stacktrace-level=panic" ]
}

@test "controller/Deployment: manager logging set custom log level trace" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml \
  --set 'controller.manager.logging.level=trace' \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "12" ]
  actual=$(echo "$object" | yq '.[9]' | tee /dev/stderr)
  [ "${actual}" = "--zap-log-level=6" ]
  actual=$(echo "$object" | yq '.[10]' | tee /dev/stderr)
  [ "${actual}" = "--zap-time-encoding=rfc3339" ]
  actual=$(echo "$object" | yq '.[11]' | tee /dev/stderr)
  [ "${actual}" = "--zap-stacktrace-level=panic" ]
}

@test "controller/Deployment: manager logging with intersecting log level extraArgs" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml \
  --set 'controller.manager.extraArgs={--zap-log-level=extra,--bar=qux}' \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "13" ]
  actual=$(echo "$object" | yq '.[9]' | tee /dev/stderr)
  [ "${actual}" = "--zap-time-encoding=rfc3339" ]
  actual=$(echo "$object" | yq '.[10]' | tee /dev/stderr)
  [ "${actual}" = "--zap-stacktrace-level=panic" ]
  actual=$(echo "$object" | yq '.[11]' | tee /dev/stderr)
  [ "${actual}" = "--zap-log-level=extra" ]
  actual=$(echo "$object" | yq '.[12]' | tee /dev/stderr)
  [ "${actual}" = "--bar=qux" ]
}

@test "controller/Deployment: manager logging with intersecting time encoding extraArgs" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml \
  --set 'controller.manager.extraArgs={--zap-time-encoding=extra,--bar=qux}' \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "13" ]
  actual=$(echo "$object" | yq '.[9]' | tee /dev/stderr)
  [ "${actual}" = "--zap-log-level=info" ]
  actual=$(echo "$object" | yq '.[10]' | tee /dev/stderr)
  [ "${actual}" = "--zap-stacktrace-level=panic" ]
  actual=$(echo "$object" | yq '.[11]' | tee /dev/stderr)
  [ "${actual}" = "--zap-time-encoding=extra" ]
  actual=$(echo "$object" | yq '.[12]' | tee /dev/stderr)
  [ "${actual}" = "--bar=qux" ]
}

@test "controller/Deployment: manager logging with intersecting stacktrace level extraArgs" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml \
  --set 'controller.manager.extraArgs={--zap-stacktrace-level=extra,--bar=qux}' \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "13" ]
  actual=$(echo "$object" | yq '.[9]' | tee /dev/stderr)
  [ "${actual}" = "--zap-log-level=info" ]
  actual=$(echo "$object" | yq '.[10]' | tee /dev/stderr)
  [ "${actual}" = "--zap-time-encoding=rfc3339" ]
  actual=$(echo "$object" | yq '.[11]' | tee /dev/stderr)
  [ "${actual}" = "--zap-stacktrace-level=extra" ]
  actual=$(echo "$object" | yq '.[12]' | tee /dev/stderr)
  [ "${actual}" = "--bar=qux" ]
}

@test "controller/Deployment: manager logging with all intersecting extraArgs" {
  cd `chart_dir`
  local object
  object=$(helm template \
  --debug \
  -s templates/deployment.yaml \
  --set 'controller.manager.extraArgs={--zap-log-level=extra,-zap-time-encoding=extra,-zap-stacktrace-level=extra,--bar=qux}' \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "13" ]
  actual=$(echo "$object" | yq '.[9]' | tee /dev/stderr)
  [ "${actual}" = "--zap-log-level=extra" ]
  actual=$(echo "$object" | yq '.[10]' | tee /dev/stderr)
  [ "${actual}" = "-zap-time-encoding=extra" ]
  actual=$(echo "$object" | yq '.[11]' | tee /dev/stderr)
  [ "${actual}" = "-zap-stacktrace-level=extra" ]
  actual=$(echo "$object" | yq '.[12]' | tee /dev/stderr)
  [ "${actual}" = "--bar=qux" ]
}

#--------------------------------------------------------------------
# image.pullPolicy
@test "controller/Deployment: imagePullPolicy default" {
  cd `chart_dir`
  local deployment=$(helm template \
  -s templates/deployment.yaml  \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager")' | tee /dev/stderr)

  local actual
  actual=$(echo "${deployment}" | yq '.spec.template.spec.containers[] | select(.name == "manager") | .imagePullPolicy' | tee /dev/stderr)
  [ "${actual}" = "IfNotPresent" ]

  actual=$(echo "${deployment}" | yq '.spec.template.spec.containers[] | select(.name == "kube-rbac-proxy") | .imagePullPolicy' | tee /dev/stderr)
  [ "${actual}" = "IfNotPresent" ]
}

@test "controller/Deployment: imagePullPolicy updated" {
  cd `chart_dir`
  local actual
  actual=$(helm template \
    -s templates/deployment.yaml  \
    --set 'controller.manager.image.pullPolicy=Always' \
    . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .imagePullPolicy' | tee /dev/stderr)

  [ "${actual}" = "Always" ]

  actual=$(helm template \
  -s templates/deployment.yaml  \
  --set 'controller.kubeRbacProxy.image.pullPolicy=Never' \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "kube-rbac-proxy") | .imagePullPolicy' | tee /dev/stderr)

  [ "${actual}" = "Never" ]
}

#--------------------------------------------------------------------
# strategy

@test "controller/Deployment: without strategy" {
  cd `chart_dir`
  local object
  object=$(helm template \
    -s templates/deployment.yaml \
    . | \
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '.strategy' | tee /dev/stderr)
  [ "${actual}" = "null" ]
}

@test "controller/Deployment: with rollingUpdate strategy" {
  cd `chart_dir`
  local object
  object=$(helm template \
    -s templates/deployment.yaml \
    --set 'controller.strategy.type=rollingUpdate' \
    --set 'controller.strategy.rollingUpdate.maxSurge=1' \
    --set 'controller.strategy.rollingUpdate.maxUnavailable=1' \
    . | \
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '.strategy | length' | tee /dev/stderr)
  [ "${actual}" = "2" ]
  actual=$(echo "$object" | yq '.strategy.type' | tee /dev/stderr)
  [ "${actual}" = "rollingUpdate" ]
  actual=$(echo "$object" | yq '.strategy.rollingUpdate | length' | tee /dev/stderr)
  [ "${actual}" = "2" ]
  actual=$(echo "$object" | yq '.strategy.rollingUpdate.maxSurge' | tee /dev/stderr)
  [ "${actual}" = "1" ]
  actual=$(echo "$object" | yq '.strategy.rollingUpdate.maxUnavailable' | tee /dev/stderr)
  [ "${actual}" = "1" ]
}

@test "controller/Deployment: hookPreDelete Job" {
  cd "$(chart_dir)"
  local job
  job=$(helm template \
    -s templates/deployment.yaml  \
    . | tee /dev/stderr |
  yq 'select(.kind == "Job")' | tee /dev/stderr)
  [ "$(echo "${job}" | \
  yq '(.spec.template.spec.containers | length) == "1"')" = "true" ]
  [ "$(echo "${job}" | \
  yq '.spec.template.spec.containers[0].command[0] == "/vault-secrets-operator"')" = "true" ]
  [ "$(echo "${job}" | \
  yq '(.spec.template.spec.containers[0].args | length) == "2"')" = "true" ]
  [ "$(echo "${job}" | \
  yq '.spec.template.spec.containers[0].args[0]  == "--uninstall"')" = "true" ]
  [ "$(echo "${job}" | \
  yq '.spec.template.spec.containers[0].args[1]  == "--pre-delete-hook-timeout-seconds=120"')" = "true" ]
  [ "$(echo "${job}" | \
  yq '(.spec.template.spec.containers[0].imagePullPolicy == "IfNotPresent")')" = "true" ]
}


#--------------------------------------------------------------------
# kubeClient

@test "controller/Deployment: kubeClient qps not set by default" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq 'contains(["--kube-client-qps"])' | tee /dev/stderr)
  [ "${actual}" = "false" ]
}

@test "controller/Deployment: kubeClient qps can be set" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  --set 'controller.manager.kubeClient.qps=200' \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq 'contains(["--kube-client-qps=200"])' | tee /dev/stderr)
  [ "${actual}" = "true" ]
}

@test "controller/Deployment: kubeClient burst not set by default" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq 'contains(["--kube-client-burst"])' | tee /dev/stderr)
  [ "${actual}" = "false" ]
}

@test "controller/Deployment: kubeClient burst can be set" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  --set 'controller.manager.kubeClient.burst=2000' \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .args' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq 'contains(["--kube-client-burst=2000"])' | tee /dev/stderr)
  [ "${actual}" = "true" ]
}

#--------------------------------------------------------------------
# podDisruptionBudget

@test "controller/PodDisruptionBudget: not created by default" {
  cd `chart_dir`
  local actual=$(helm template \
    -s templates/poddisruptionbudget.yaml \
    . | tee /dev/stderr |
    yq 'select(.kind == "PodDisruptionBudget")' | tee /dev/stderr)
  [ "${actual}" = "" ]
}

@test "controller/PodDisruptionBudget: created when replicas > 1 and enabled" {
  cd `chart_dir`
  local actual=$(helm template \
    -s templates/poddisruptionbudget.yaml \
    --set 'controller.replicas=3' \
    --set 'controller.podDisruptionBudget.enabled=true' \
    . | tee /dev/stderr |
    yq 'select(.kind == "PodDisruptionBudget")' | tee /dev/stderr)
  [ "${actual}" != "" ]
}

@test "controller/PodDisruptionBudget: maxUnavailable can be set to an integer" {
  cd `chart_dir`
  local actual=$(helm template \
    -s templates/poddisruptionbudget.yaml \
    --set 'controller.replicas=3' \
    --set 'controller.podDisruptionBudget.enabled=true' \
    --set 'controller.podDisruptionBudget.maxUnavailable=2' \
    . | tee /dev/stderr |
    yq '.spec.maxUnavailable' | tee /dev/stderr)
  [ "${actual}" = "2" ]
}

@test "controller/PodDisruptionBudget: maxUnavailable can be set as percentage" {
  cd `chart_dir`
  local actual=$(helm template \
    -s templates/poddisruptionbudget.yaml \
    --set 'controller.replicas=3' \
    --set 'controller.podDisruptionBudget.enabled=true' \
    --set 'controller.podDisruptionBudget.maxUnavailable=50%' \
    . | tee /dev/stderr |
    yq '.spec.maxUnavailable' | tee /dev/stderr)
  [ "${actual}" = "50%" ]
}

@test "controller/PodDisruptionBudget: minAvailable can be set to an integer" {
  cd `chart_dir`
  local actual=$(helm template \
    -s templates/poddisruptionbudget.yaml \
    --set 'controller.replicas=3' \
    --set 'controller.podDisruptionBudget.enabled=true' \
    --set 'controller.podDisruptionBudget.minAvailable=2' \
    . | tee /dev/stderr |
    yq '.spec.minAvailable' | tee /dev/stderr)
  [ "${actual}" = "2" ]
}

@test "controller/PodDisruptionBudget: minAvailable can be set as a percentage" {
  cd `chart_dir`
  local actual=$(helm template \
    -s templates/poddisruptionbudget.yaml \
    --set 'controller.replicas=3' \
    --set 'controller.podDisruptionBudget.enabled=true' \
    --set 'controller.podDisruptionBudget.minAvailable=50%' \
    . | tee /dev/stderr |
    yq '.spec.minAvailable' | tee /dev/stderr)
  [ "${actual}" = "50%" ]
}

@test "controller/PodDisruptionBudget: maxUnavailable and minAvailable cannot be set together" {
  cd `chart_dir`
  run helm template \
    -s templates/poddisruptionbudget.yaml \
    --set 'controller.replicas=3' \
    --set 'controller.podDisruptionBudget.enabled=true' \
    --set 'controller.podDisruptionBudget.maxUnavailable=2' \
    --set 'controller.podDisruptionBudget.minAvailable=2' \
    .
  [ "$status" -eq 1 ]
}

#--------------------------------------------------------------------
# priorityClassName

@test "controller/Deployment: priorityClassName not set by default" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.priorityClassName' | tee /dev/stderr)

  [ "${object}" = "null" ]
}

@test "controller/Deployment: priorityClassName can be set" {
  cd `chart_dir`
  local object
  object=$(helm template \
  -s templates/deployment.yaml  \
  --set 'controller.priorityClassName=high-priority' \
  . | tee /dev/stderr |
  yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.priorityClassName' | tee /dev/stderr)

  [ "${object}" = "high-priority" ]
}

@test "controller/Deployment: priorityClassName applied to all Jobs" {
  cd `chart_dir`
  local objects
  objects=$(helm template \
  -s templates/deployment.yaml  \
  --set 'controller.priorityClassName=high-priority' \
  . | tee /dev/stderr |
  yq 'select(.kind == "Job") | .spec.template.spec.priorityClassName' | tee /dev/stderr)

  for object in $objects; do
    [ "${object}" = "high-priority" ]
  done
}

#--------------------------------------------------------------------
# topologySpreadConstraints

@test "controller/Deployment: topologySpreadConstraints not set by default" {
  cd `chart_dir`
  local object
  object=$(helm template \
    -s templates/deployment.yaml \
    . | tee /dev/stderr |
    yq '.spec.template.spec.topologySpreadConstraints | select(documentIndex == 1)' | tee /dev/stderr)

  [ "${object}" = null ]
}

@test "controller/Deployment: single topologySpreadConstraint can be set" {
  cd `chart_dir`
  local object
  object=$(helm template \
    -s templates/deployment.yaml \
    --set "controller.topologySpreadConstraints[0].maxSkew=1" \
    --set "controller.topologySpreadConstraints[0].topologyKey=zone" \
    --set "controller.topologySpreadConstraints[0].whenUnsatisfiable=DoNotSchedule" \
    . | tee /dev/stderr |
    yq '.spec.template.spec.topologySpreadConstraints | select(documentIndex == 1)' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "1" ]
  actual=$(echo "$object" | yq '.[0].maxSkew' | tee /dev/stderr)
  [ "${actual}" = "1" ]
  actual=$(echo "$object" | yq '.[0].topologyKey' | tee /dev/stderr)
  [ "${actual}" = "zone" ]
  actual=$(echo "$object" | yq '.[0].whenUnsatisfiable' | tee /dev/stderr)
  [ "${actual}" = "DoNotSchedule" ]
}

#--------------------------------------------------------------------
# controller.manager.volumes

@test "controller/Deployment: default volumes includes only podinfo" {
  cd `chart_dir`
  local object
  object=$(helm template \
    -s templates/deployment.yaml \
    . | tee /dev/stderr |
    yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.volumes' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "1" ]
  actual=$(echo "$object" | yq '.[0].name' | tee /dev/stderr)
  [ "${actual}" = "podinfo" ]
  actual=$(echo "$object" | yq '.[0].downwardAPI' | tee /dev/stderr)
  [ "${actual}" != "null" ]
}

@test "controller/Deployment: default volumeMounts includes only podinfo" {
  cd `chart_dir`
  local object
  object=$(helm template \
    -s templates/deployment.yaml \
    . | tee /dev/stderr |
    yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .volumeMounts' | tee /dev/stderr)

  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "1" ]
  actual=$(echo "$object" | yq '.[0].name' | tee /dev/stderr)
  [ "${actual}" = "podinfo" ]
  actual=$(echo "$object" | yq '.[0].mountPath' | tee /dev/stderr)
  [ "${actual}" = "/var/run/podinfo" ]
}

@test "controller/Deployment: can add a secret volume without mountPath" {
  cd `chart_dir`
  local object
  object=$(helm template \
    -s templates/deployment.yaml \
    --set 'controller.manager.volumes[0].name=my-secret' \
    --set 'controller.manager.volumes[0].secret.secretName=test-secret' \
    --set 'controller.manager.volumes[0].secret.defaultMode=0400' \
    . | tee /dev/stderr |
    yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.volumes' | tee /dev/stderr)

  # Should have 2 volumes: podinfo + my-secret
  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "2" ]
  
  # First volume should still be podinfo
  actual=$(echo "$object" | yq '.[0].name' | tee /dev/stderr)
  [ "${actual}" = "podinfo" ]
  
  # Second volume should be the secret
  actual=$(echo "$object" | yq '.[1].name' | tee /dev/stderr)
  [ "${actual}" = "my-secret" ]
  actual=$(echo "$object" | yq '.[1].secret.secretName' | tee /dev/stderr)
  [ "${actual}" = "test-secret" ]
  actual=$(echo "$object" | yq '.[1].secret.defaultMode' | tee /dev/stderr)
  [ "${actual}" = "0400" ]
}

@test "controller/Deployment: volume without mountPath does not create volumeMount" {
  cd `chart_dir`
  local object
  object=$(helm template \
    -s templates/deployment.yaml \
    --set 'controller.manager.volumes[0].name=my-secret' \
    --set 'controller.manager.volumes[0].secret.secretName=test-secret' \
    . | tee /dev/stderr |
    yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .volumeMounts' | tee /dev/stderr)

  # Should only have podinfo mount
  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "1" ]
  actual=$(echo "$object" | yq '.[0].name' | tee /dev/stderr)
  [ "${actual}" = "podinfo" ]
}

@test "controller/Deployment: can add volume with mountPath" {
  cd `chart_dir`
  local volumes
  volumes=$(helm template \
    -s templates/deployment.yaml \
    --set 'controller.manager.volumes[0].name=my-secret' \
    --set 'controller.manager.volumes[0].secret.secretName=test-secret' \
    --set 'controller.manager.volumes[0].mountPath=/vault/secrets' \
    . | tee /dev/stderr |
    yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.volumes' | tee /dev/stderr)

  local mounts
  mounts=$(helm template \
    -s templates/deployment.yaml \
    --set 'controller.manager.volumes[0].name=my-secret' \
    --set 'controller.manager.volumes[0].secret.secretName=test-secret' \
    --set 'controller.manager.volumes[0].mountPath=/vault/secrets' \
    . | tee /dev/stderr |
    yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .volumeMounts' | tee /dev/stderr)

  # Check volume is defined
  local actual
  actual=$(echo "$volumes" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "2" ]
  actual=$(echo "$volumes" | yq '.[1].name' | tee /dev/stderr)
  [ "${actual}" = "my-secret" ]

  # Check volumeMount is created
  actual=$(echo "$mounts" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "2" ]
  actual=$(echo "$mounts" | yq '.[1].name' | tee /dev/stderr)
  [ "${actual}" = "my-secret" ]
  actual=$(echo "$mounts" | yq '.[1].mountPath' | tee /dev/stderr)
  [ "${actual}" = "/vault/secrets" ]
}

@test "controller/Deployment: can add volume with mountPath and readOnly" {
  cd `chart_dir`
  local mounts
  mounts=$(helm template \
    -s templates/deployment.yaml \
    --set 'controller.manager.volumes[0].name=my-secret' \
    --set 'controller.manager.volumes[0].secret.secretName=test-secret' \
    --set 'controller.manager.volumes[0].mountPath=/vault/secrets' \
    --set 'controller.manager.volumes[0].readOnly=true' \
    . | tee /dev/stderr |
    yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .volumeMounts' | tee /dev/stderr)

  local actual
  actual=$(echo "$mounts" | yq '.[1].readOnly' | tee /dev/stderr)
  [ "${actual}" = "true" ]
}

@test "controller/Deployment: volumeMount fields are omitted from volumes" {
  cd `chart_dir`
  local object
  object=$(helm template \
    -s templates/deployment.yaml \
    --set 'controller.manager.volumes[0].name=my-secret' \
    --set 'controller.manager.volumes[0].secret.secretName=test-secret' \
    --set 'controller.manager.volumes[0].secret.defaultMode=0400' \
    --set 'controller.manager.volumes[0].mountPath=/vault/secrets' \
    --set 'controller.manager.volumes[0].readOnly=true' \
    . | tee /dev/stderr |
    yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.volumes' | tee /dev/stderr)

  # Should have 2 volumes: podinfo + my-secret
  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "2" ]

  # The volume source must be preserved
  actual=$(echo "$object" | yq '.[1].name' | tee /dev/stderr)
  [ "${actual}" = "my-secret" ]
  actual=$(echo "$object" | yq '.[1].secret.secretName' | tee /dev/stderr)
  [ "${actual}" = "test-secret" ]
  actual=$(echo "$object" | yq '.[1].secret.defaultMode' | tee /dev/stderr)
  [ "${actual}" = "0400" ]

  # mountPath and readOnly are volumeMount fields and are not valid on a volume
  actual=$(echo "$object" | yq '.[1].mountPath' | tee /dev/stderr)
  [ "${actual}" = "null" ]
  actual=$(echo "$object" | yq '.[1].readOnly' | tee /dev/stderr)
  [ "${actual}" = "null" ]
}

@test "controller/Deployment: can add multiple volumes" {
  cd `chart_dir`
  local object
  object=$(helm template \
    -s templates/deployment.yaml \
    --set 'controller.manager.volumes[0].name=secret-vol' \
    --set 'controller.manager.volumes[0].secret.secretName=my-secret' \
    --set 'controller.manager.volumes[0].mountPath=/secrets' \
    --set 'controller.manager.volumes[1].name=config-vol' \
    --set 'controller.manager.volumes[1].configMap.name=my-config' \
    --set 'controller.manager.volumes[1].mountPath=/config' \
    --set 'controller.manager.volumes[2].name=empty-vol' \
    --set 'controller.manager.volumes[2].emptyDir={}' \
    . | tee /dev/stderr |
    yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.volumes' | tee /dev/stderr)

  # Should have 4 volumes: podinfo + 3 custom
  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "4" ]
  
  actual=$(echo "$object" | yq '.[0].name' | tee /dev/stderr)
  [ "${actual}" = "podinfo" ]
  actual=$(echo "$object" | yq '.[1].name' | tee /dev/stderr)
  [ "${actual}" = "secret-vol" ]
  actual=$(echo "$object" | yq '.[2].name' | tee /dev/stderr)
  [ "${actual}" = "config-vol" ]
  actual=$(echo "$object" | yq '.[3].name' | tee /dev/stderr)
  [ "${actual}" = "empty-vol" ]
}

@test "controller/Deployment: cannot override podinfo volume" {
  cd `chart_dir`
  local object
  object=$(helm template \
    -s templates/deployment.yaml \
    --set 'controller.manager.volumes[0].name=podinfo' \
    --set 'controller.manager.volumes[0].emptyDir={}' \
    --set 'controller.manager.volumes[1].name=my-secret' \
    --set 'controller.manager.volumes[1].secret.secretName=test-secret' \
    . | tee /dev/stderr |
    yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.volumes' | tee /dev/stderr)

  # Should have 2 volumes: podinfo (original) + my-secret
  # The podinfo override should be filtered out
  local actual
  actual=$(echo "$object" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "2" ]
  
  # First should still be the downwardAPI podinfo
  actual=$(echo "$object" | yq '.[0].name' | tee /dev/stderr)
  [ "${actual}" = "podinfo" ]
  actual=$(echo "$object" | yq '.[0].downwardAPI' | tee /dev/stderr)
  [ "${actual}" != "null" ]
  actual=$(echo "$object" | yq '.[0].emptyDir' | tee /dev/stderr)
  [ "${actual}" = "null" ]
  
  # Second should be my-secret
  actual=$(echo "$object" | yq '.[1].name' | tee /dev/stderr)
  [ "${actual}" = "my-secret" ]
}

@test "controller/Deployment: cannot override podinfo volumeMount path" {
  cd `chart_dir`
  local mounts
  mounts=$(helm template \
    -s templates/deployment.yaml \
    --set 'controller.manager.volumes[0].name=podinfo' \
    --set 'controller.manager.volumes[0].emptyDir={}' \
    --set 'controller.manager.volumes[0].mountPath=/different/path' \
    . | tee /dev/stderr |
    yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .volumeMounts' | tee /dev/stderr)

  # Should only have the original podinfo mount
  local actual
  actual=$(echo "$mounts" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "1" ]
  actual=$(echo "$mounts" | yq '.[0].name' | tee /dev/stderr)
  [ "${actual}" = "podinfo" ]
  actual=$(echo "$mounts" | yq '.[0].mountPath' | tee /dev/stderr)
  [ "${actual}" = "/var/run/podinfo" ]
}

@test "controller/Deployment: cannot use podinfo mountPath with different volume name" {
  cd "$(chart_dir)"
  mounts=$(helm template \
    -s templates/deployment.yaml \
    --set 'controller.manager.volumes[0].name=my-volume' \
    --set 'controller.manager.volumes[0].emptyDir={}' \
    --set 'controller.manager.volumes[0].mountPath=/var/run/podinfo' \
    . | tee /dev/stderr |
    yq 'select(.kind == "Deployment" and .metadata.labels."control-plane" == "controller-manager") | .spec.template.spec.containers[] | select(.name == "manager") | .volumeMounts' | tee /dev/stderr)

  # Should only have the original podinfo mount, user's mount should be filtered out
  local actual
  actual=$(echo "$mounts" | yq '. | length' | tee /dev/stderr)
  [ "${actual}" = "1" ]
  actual=$(echo "$mounts" | yq '.[0].name' | tee /dev/stderr)
  [ "${actual}" = "podinfo" ]
  actual=$(echo "$mounts" | yq '.[0].mountPath' | tee /dev/stderr)
  [ "${actual}" = "/var/run/podinfo" ]
}
