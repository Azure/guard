/*
Copyright The Guard Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package rbac

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"

	azureutils "go.kubeguard.dev/guard/util/azure"
	errutils "go.kubeguard.dev/guard/util/error"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	authzv1 "k8s.io/api/authorization/v1"
)

const (
	resourceId      = "resourceId"
	aksClusterType  = "aks"
	subresourceAttr = "Microsoft.ContainerService/managedClusters/resources:subresource"

	customResourceGroupAttr = "Microsoft.ContainerService/managedClusters/customResources:group"
	customResourceKindAttr  = "Microsoft.ContainerService/managedClusters/customResources:kind"

	alphaGroup = "alpha.example.com"
	alphaKind  = "widgets"
	betaGroup  = "beta.example.com"
	betaKind   = "gadgets"

	verbPatch = "patch"
)

func createOperationsMap(clusterType string) azureutils.OperationsMap {
	return azureutils.OperationsMap{
		"apps": azureutils.ResourceAndVerbMap{
			"deployments": azureutils.VerbAndActionsMap{
				"read":   azureutils.DataAction{ActionInfo: azureutils.AuthorizationActionInfo{AuthorizationEntity: azureutils.AuthorizationEntity{Id: fmt.Sprintf("%s/apps/deployments/read", clusterType)}, IsDataAction: true}, IsNamespacedResource: true},
				"write":  azureutils.DataAction{ActionInfo: azureutils.AuthorizationActionInfo{AuthorizationEntity: azureutils.AuthorizationEntity{Id: fmt.Sprintf("%s/apps/deployments/write", clusterType)}, IsDataAction: true}, IsNamespacedResource: true},
				"delete": azureutils.DataAction{ActionInfo: azureutils.AuthorizationActionInfo{AuthorizationEntity: azureutils.AuthorizationEntity{Id: fmt.Sprintf("%s/apps/deployments/delete", clusterType)}, IsDataAction: true}, IsNamespacedResource: true},
			},
		},
		"v1": azureutils.ResourceAndVerbMap{
			"persistentvolumes": azureutils.VerbAndActionsMap{
				"read":   azureutils.DataAction{ActionInfo: azureutils.AuthorizationActionInfo{AuthorizationEntity: azureutils.AuthorizationEntity{Id: fmt.Sprintf("%s/persistentvolumes/read", clusterType)}, IsDataAction: true}, IsNamespacedResource: false},
				"write":  azureutils.DataAction{ActionInfo: azureutils.AuthorizationActionInfo{AuthorizationEntity: azureutils.AuthorizationEntity{Id: fmt.Sprintf("%s/persistentvolumes/write", clusterType)}, IsDataAction: true}, IsNamespacedResource: false},
				"delete": azureutils.DataAction{ActionInfo: azureutils.AuthorizationActionInfo{AuthorizationEntity: azureutils.AuthorizationEntity{Id: fmt.Sprintf("%s/persistentvolumes/delete", clusterType)}, IsDataAction: true}, IsNamespacedResource: false},
			},
			"pods": azureutils.VerbAndActionsMap{
				"read":        azureutils.DataAction{ActionInfo: azureutils.AuthorizationActionInfo{AuthorizationEntity: azureutils.AuthorizationEntity{Id: fmt.Sprintf("%s/pods/read", clusterType)}, IsDataAction: true}, IsNamespacedResource: true},
				"write":       azureutils.DataAction{ActionInfo: azureutils.AuthorizationActionInfo{AuthorizationEntity: azureutils.AuthorizationEntity{Id: fmt.Sprintf("%s/pods/write", clusterType)}, IsDataAction: true}, IsNamespacedResource: true},
				"delete":      azureutils.DataAction{ActionInfo: azureutils.AuthorizationActionInfo{AuthorizationEntity: azureutils.AuthorizationEntity{Id: fmt.Sprintf("%s/pods/delete", clusterType)}, IsDataAction: true}, IsNamespacedResource: true},
				"exec/action": azureutils.DataAction{ActionInfo: azureutils.AuthorizationActionInfo{AuthorizationEntity: azureutils.AuthorizationEntity{Id: fmt.Sprintf("%s/pods/exec/action", clusterType)}, IsDataAction: true}, IsNamespacedResource: true},
			},
		},
	}
}

// setStoredOperationsMap overrides the package-level getStoredOperationsMap seam
// for the duration of the test and restores it on cleanup. getStoredOperationsMap
// is package state; a test that mutates it without restoring leaks its setup into
// later tests (in source order), making outcomes order-dependent.
func setStoredOperationsMap(t *testing.T, m azureutils.OperationsMap) {
	t.Helper()
	prev := getStoredOperationsMap
	t.Cleanup(func() { getStoredOperationsMap = prev })
	getStoredOperationsMap = func() azureutils.OperationsMap { return m }
}

func Test_getScope(t *testing.T) {
	type args struct {
		resourceId                      string
		attr                            *authzv1.ResourceAttributes
		useNamespaceResourceScopeFormat bool
	}
	tests := []struct {
		name string
		args args
		want string
	}{
		{"nilAttr", args{"resourceId", nil, false}, "resourceId"},
		{"bothnil", args{"", nil, false}, ""},
		{"emptyRes", args{"", &authzv1.ResourceAttributes{Namespace: ""}, false}, ""},
		{"emptyNS", args{"resourceId", &authzv1.ResourceAttributes{Namespace: ""}, false}, "resourceId"},
		{"bothPresent", args{"resourceId", &authzv1.ResourceAttributes{Namespace: "test"}, false}, "resourceId/namespaces/test"},
		{"nilAttrNewScope", args{"resourceId", nil, true}, "resourceId"},
		{"bothnilNewScope", args{"", nil, true}, ""},
		{"emptyResNewScope", args{"", &authzv1.ResourceAttributes{Namespace: ""}, true}, ""},
		{"emptyNSNewScope", args{"resourceId", &authzv1.ResourceAttributes{Namespace: ""}, true}, "resourceId"},
		{"bothPresentNewScope", args{"resourceId", &authzv1.ResourceAttributes{Namespace: "test"}, true}, "resourceId/providers/Microsoft.KubernetesConfiguration/namespaces/test"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := getScope(tt.args.resourceId, tt.args.attr, tt.args.useNamespaceResourceScopeFormat); got != tt.want {
				t.Errorf("getScope() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_getManagedNamespaceScope(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		request  *authzv1.SubjectAccessReviewSpec
		wantOk   bool
		wantPath string
	}{
		{
			name:     "nil ResourceAttributes",
			request:  &authzv1.SubjectAccessReviewSpec{ResourceAttributes: nil},
			wantOk:   false,
			wantPath: "",
		},
		{
			name:     "empty Namespace",
			request:  &authzv1.SubjectAccessReviewSpec{ResourceAttributes: &authzv1.ResourceAttributes{Namespace: ""}},
			wantOk:   false,
			wantPath: "",
		},
		{
			name:     "valid Namespace",
			request:  &authzv1.SubjectAccessReviewSpec{ResourceAttributes: &authzv1.ResourceAttributes{Namespace: "dev"}},
			wantOk:   true,
			wantPath: "managedNamespaces/dev",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			gotOk, gotPath := getManagedNameSpaceScope(tt.request)
			if gotOk != tt.wantOk || gotPath != tt.wantPath {
				t.Errorf("getManagedNamespaceScope() = (%v, %q), want (%v, %q)", gotOk, gotPath, tt.wantOk, tt.wantPath)
			}
		})
	}
}

func Test_getValidSecurityGroups(t *testing.T) {
	type args struct {
		groups []string
	}
	tests := []struct {
		name string
		args args
		want []string
	}{
		{"nilGroup", args{nil}, nil},
		{"emptyGroup", args{[]string{}}, nil},
		{"noGuidGroup", args{[]string{"abc", "def", "system:ghi"}}, nil},
		{
			"someGroup",
			args{[]string{"abc", "1cffe3ae-93c0-4a87-9484-2e90e682aae9", "sys:admin", "", "0ab7f20f-8e9a-43ba-b5ac-1811c91b3d40"}},
			[]string{"1cffe3ae-93c0-4a87-9484-2e90e682aae9", "0ab7f20f-8e9a-43ba-b5ac-1811c91b3d40"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := getValidSecurityGroups(tt.args.groups); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("getValidSecurityGroups() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_getDataActions(t *testing.T) {
	type args struct {
		isCrTest       bool
		isSubresTest   bool
		isWildcardTest bool
		subRevReq      *authzv1.SubjectAccessReviewSpec
		clusterType    string
	}
	tests := []struct {
		name string
		args args
		want []azureutils.AuthorizationActionInfo
	}{
		{
			aksClusterType,
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					NonResourceAttributes: &authzv1.NonResourceAttributes{Path: "/apis", Verb: "list"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/apis/read"}, IsDataAction: true}},
		},

		{
			"aks2",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					NonResourceAttributes: &authzv1.NonResourceAttributes{Path: "/logs", Verb: "get"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/logs/read"}, IsDataAction: true}},
		},

		{
			"fleet",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					NonResourceAttributes: &authzv1.NonResourceAttributes{Path: "/apis", Verb: "list"},
				}, clusterType: "fleet",
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "fleet/apis/read"}, IsDataAction: true}},
		},

		{
			"fleet2",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					NonResourceAttributes: &authzv1.NonResourceAttributes{Path: "/logs", Verb: "get"},
				}, clusterType: "fleet",
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "fleet/logs/read"}, IsDataAction: true}},
		},

		{
			"arc",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "pods", Subresource: "status", Version: "v1", Name: "test", Verb: "delete"},
				}, clusterType: "arc",
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "arc/pods/delete"}, IsDataAction: true}},
		},

		{
			"arc2",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "apps", Resource: "apps/deployments", Subresource: "status", Version: "v1", Name: "test", Verb: "create"},
				}, clusterType: "arc",
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "arc/apps/apps/deployments/write"}, IsDataAction: true}},
		},

		{
			"arc3",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "policy", Resource: "podsecuritypolicies", Subresource: "status", Version: "v1", Name: "test", Verb: "use"},
				}, clusterType: "arc",
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "arc/policy/podsecuritypolicies/use/action"}, IsDataAction: true}},
		},

		{
			"aks3",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "authentication.k8s.io", Resource: "userextras", Subresource: "scopes", Version: "v1", Name: "test", Verb: "impersonate"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/authentication.k8s.io/userextras/impersonate/action"}, IsDataAction: true}},
		},

		{
			"fleet3",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "authentication.k8s.io", Resource: "userextras", Subresource: "scopes", Version: "v1", Name: "test", Verb: "impersonate"},
				}, clusterType: "fleet",
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "fleet/authentication.k8s.io/userextras/impersonate/action"}, IsDataAction: true}},
		},

		{
			"arc4",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "rbac.authorization.k8s.io", Resource: "clusterroles", Subresource: "status", Version: "v1", Name: "test", Verb: "bind"},
				}, clusterType: "arc",
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "arc/rbac.authorization.k8s.io/clusterroles/bind/action"}, IsDataAction: true}},
		},

		{
			"aks4",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "rbac.authorization.k8s.io", Resource: "clusterroles", Subresource: "status", Version: "v1", Name: "test", Verb: "escalate"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/rbac.authorization.k8s.io/clusterroles/escalate/action"}, IsDataAction: true}},
		},

		{
			"fleet4",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "rbac.authorization.k8s.io", Resource: "clusterroles", Subresource: "status", Version: "v1", Name: "test", Verb: "escalate"},
				}, clusterType: "fleet",
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "fleet/rbac.authorization.k8s.io/clusterroles/escalate/action"}, IsDataAction: true}},
		},

		{
			"aimanager-inference",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "namespaces", Version: "v1", Name: "test", Verb: "inference"},
				}, clusterType: "Microsoft.ContainerService/aiManagers",
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "Microsoft.ContainerService/aiManagers/namespaces/inference/action"}, IsDataAction: true}},
		},

		{
			"arc5",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "scheduling.k8s.io", Resource: "priorityclasses", Subresource: "status", Version: "v1", Name: "test", Verb: "update"},
				}, clusterType: "arc",
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "arc/scheduling.k8s.io/priorityclasses/write"}, IsDataAction: true}},
		},

		{
			"aks5",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "events.k8s.io", Resource: "events", Subresource: "status", Version: "v1", Name: "test", Verb: "watch"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/events.k8s.io/events/read"}, IsDataAction: true}},
		},

		{
			"fleet5",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "events.k8s.io", Resource: "events", Subresource: "status", Version: "v1", Name: "test", Verb: "watch"},
				}, clusterType: "fleet",
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "fleet/events.k8s.io/events/read"}, IsDataAction: true}},
		},

		{
			"arc6",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "batch", Resource: "cronjobs", Subresource: "status", Version: "v1", Name: "test", Verb: "patch"},
				}, clusterType: "arc",
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "arc/batch/cronjobs/write"}, IsDataAction: true}},
		},

		// approvals has no published DataAction, so it keeps collapsing into the
		// parent delete rather than composing an ungrantable action.
		{
			"aks6",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "certificates.k8s.io", Resource: "certificatesigningrequests", Subresource: "approvals", Version: "v1", Name: "test", Verb: "deletecollection"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/certificates.k8s.io/certificatesigningrequests/delete"}, IsDataAction: true}},
		},

		{
			"fleet6",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "certificates.k8s.io", Resource: "certificatesigningrequests", Subresource: "approvals", Version: "v1", Name: "test", Verb: "deletecollection"},
				}, clusterType: "fleet",
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "fleet/certificates.k8s.io/certificatesigningrequests/delete"}, IsDataAction: true}},
		},

		{
			aksClusterType,
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "pods", Subresource: "exec", Version: "v1", Name: "test", Verb: "create"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/exec/action"}, IsDataAction: true}},
		},

		{
			"fleet",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "pods", Subresource: "exec", Version: "v1", Name: "test", Verb: "create"},
				}, clusterType: "fleet",
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "fleet/pods/exec/action"}, IsDataAction: true}},
		},

		// pods/proxy, services/proxy and nodes/proxy must produce a distinct
		// DataAction so that a GET on the proxy subresource does NOT collapse
		// onto <resource>/read, keeping the same granularity as the upstream
		// Kubernetes RBAC model.
		{
			"podsProxyGetAKS",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "pods", Subresource: "proxy", Version: "v1", Name: "test", Verb: "get"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/proxy/action"}, IsDataAction: true}},
		},

		{
			"podsProxyGetFleet",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "pods", Subresource: "proxy", Version: "v1", Name: "test", Verb: "get"},
				}, clusterType: "fleet",
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "fleet/pods/proxy/action"}, IsDataAction: true}},
		},

		// pods/attach and pods/portforward are distinct authorization targets
		// in upstream Kubernetes (bootstrappolicy edit role) and must map to
		// their own DataAction rather than collapsing onto pods/read.
		{
			"podsAttachGetAKS",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "pods", Subresource: "attach", Version: "v1", Name: "test", Verb: "get"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/attach/action"}, IsDataAction: true}},
		},

		{
			"podsPortForwardGetAKS",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "pods", Subresource: "portforward", Version: "v1", Name: "test", Verb: "get"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/portforward/action"}, IsDataAction: true}},
		},

		{
			"podsPortForwardGetFleet",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "pods", Subresource: "portforward", Version: "v1", Name: "test", Verb: "get"},
				}, clusterType: "fleet",
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "fleet/pods/portforward/action"}, IsDataAction: true}},
		},

		{
			"servicesProxyGetAKS",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "services", Subresource: "proxy", Version: "v1", Name: "test", Verb: "get"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/services/proxy/action"}, IsDataAction: true}},
		},

		{
			"nodesProxyGetAKS",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "nodes", Subresource: "proxy", Version: "v1", Name: "test", Verb: "get"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/nodes/proxy/action"}, IsDataAction: true}},
		},

		// serviceaccounts/token is the TokenRequest API. Upstream Kubernetes
		// lists it as its own resource in the aggregate-to-edit ClusterRole,
		// separate from the write rule on serviceaccounts, so it must produce a
		// distinct DataAction instead of collapsing onto serviceaccounts/write.
		{
			"serviceAccountsTokenCreateAKS",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "serviceaccounts", Subresource: "token", Version: "v1", Name: "test", Verb: "create"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/serviceaccounts/token/action"}, IsDataAction: true}},
		},

		{
			"serviceAccountsTokenCreateFleet",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "serviceaccounts", Subresource: "token", Version: "v1", Name: "test", Verb: "create"},
				}, clusterType: "fleet",
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "fleet/serviceaccounts/token/action"}, IsDataAction: true}},
		},

		// Writing the ServiceAccount object itself is unchanged: it must still
		// map to serviceaccounts/write, so the change does not over-restrict
		// ordinary ServiceAccount CRUD.
		{
			"serviceAccountsCreateWithoutSubresourceUnchanged",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "serviceaccounts", Version: "v1", Name: "test", Verb: "create"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/serviceaccounts/write"}, IsDataAction: true}},
		},

		// The impersonate verb names the operation itself and has no subresource,
		// so it resolves through the verb mapping, not the safe-subresource check.
		{
			"serviceAccountsImpersonateUnchanged",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "serviceaccounts", Version: "v1", Name: "test", Verb: "impersonate"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/serviceaccounts/impersonate/action"}, IsDataAction: true}},
		},

		// status is safe: it collapses to the parent read action.
		{
			"podsStatusSubresourceStillCollapsed",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "pods", Subresource: "status", Version: "v1", Name: "test", Verb: "get"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/read"}, IsDataAction: true}},
		},

		// Subresources with no published DataAction keep collapsing into the
		// parent action: composing one would deny requests that work today and
		// leave no way to grant them back.
		{
			"csrApprovalHasNoPublishedAction",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "certificates.k8s.io", Resource: "certificatesigningrequests", Subresource: "approval", Version: "v1", Name: "test", Verb: "update"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/certificates.k8s.io/certificatesigningrequests/write"}, IsDataAction: true}},
		},

		{
			"podsEphemeralContainersHasNoPublishedAction",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "pods", Subresource: "ephemeralcontainers", Version: "v1", Name: "test", Verb: "update"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/write"}, IsDataAction: true}},
		},

		{
			"podsEvictionHasNoPublishedAction",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "pods", Subresource: "eviction", Version: "v1", Name: "test", Verb: "create"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/write"}, IsDataAction: true}},
		},

		{
			"podsBindingHasNoPublishedAction",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "pods", Subresource: "binding", Version: "v1", Name: "test", Verb: "create"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/write"}, IsDataAction: true}},
		},

		{
			"podsResizeHasNoPublishedAction",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "pods", Subresource: "resize", Version: "v1", Name: "test", Verb: "patch"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/write"}, IsDataAction: true}},
		},

		{
			"namespacesFinalizeHasNoPublishedAction",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "namespaces", Subresource: "finalize", Version: "v1", Name: "test", Verb: "update"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/namespaces/write"}, IsDataAction: true}},
		},

		// pods/exec is the counter-case: its action IS published, so it stays
		// distinct rather than collapsing into pods/write.
		{
			"podsExecHasPublishedAction",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "pods", Subresource: "exec", Version: "v1", Name: "test", Verb: "create"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/exec/action"}, IsDataAction: true}},
		},

		// Safe subresources collapse: upstream's view role grants them with the parent.
		{
			"podsLogSubresourceCollapses",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "pods", Subresource: "log", Version: "v1", Name: "test", Verb: "get"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/read"}, IsDataAction: true}},
		},

		{
			"deploymentsScaleSubresourceCollapses",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "apps", Resource: "deployments", Subresource: "scale", Version: "v1", Name: "test", Verb: "update"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/apps/deployments/write"}, IsDataAction: true}},
		},

		// An unclassified subresource - future Kubernetes, a CRD, an aggregated
		// API - must not inherit the parent's permission. This is the inversion.
		{
			"unknownSubresourceIsNotCollapsed",
			args{
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "pods", Subresource: "somefuturesubresource", Version: "v1", Name: "test", Verb: "get"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/somefuturesubresource/action"}, IsDataAction: true}},
		},

		{
			"allStar",
			args{
				isWildcardTest: true,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "*", Resource: "*", Subresource: "*", Version: "*", Name: "test", Verb: "*"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/apps/deployments/delete"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/apps/deployments/read"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/apps/deployments/write"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/persistentvolumes/read"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/persistentvolumes/write"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/persistentvolumes/delete"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/write"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/delete"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/exec/action"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/read"}, IsDataAction: true},
			},
		},

		{
			"allStarNSscope",
			args{
				isWildcardTest: true,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "*", Resource: "*", Subresource: "*", Version: "*", Name: "test", Verb: "*", Namespace: "kube-system"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/apps/deployments/delete"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/apps/deployments/read"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/apps/deployments/write"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/read"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/write"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/delete"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/exec/action"}, IsDataAction: true},
			},
		},

		{
			"resAndGroupStarNSScope",
			args{
				isWildcardTest: true,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "*", Resource: "*", Subresource: "*", Version: "*", Name: "test", Verb: "get", Namespace: "kube-system"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/apps/deployments/read"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/read"}, IsDataAction: true},
			},
		},

		{
			"verbAndGroupStar",
			args{
				isWildcardTest: true,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "*", Resource: "pods", Subresource: "*", Version: "*", Name: "test", Verb: "*", Namespace: "kube-system"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/read"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/write"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/delete"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/exec/action"}, IsDataAction: true},
			},
		},

		{
			"verbAndResStarNsScope",
			args{
				isWildcardTest: true,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "*", Subresource: "*", Version: "*", Name: "test", Verb: "*", Namespace: "kube-system"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/write"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/delete"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/exec/action"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/read"}, IsDataAction: true},
			},
		},

		{
			"verbIsStar",
			args{
				isWildcardTest: true,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "persistentvolumes", Subresource: "*", Version: "*", Name: "test", Verb: "*"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/persistentvolumes/read"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/persistentvolumes/write"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/persistentvolumes/delete"}, IsDataAction: true},
			},
		},

		{
			"resourceIsStar",
			args{
				isWildcardTest: true,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "*", Subresource: "*", Version: "*", Name: "test", Verb: "delete"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/persistentvolumes/delete"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/delete"}, IsDataAction: true},
			},
		},

		{
			"groupIsStar",
			args{
				isWildcardTest: true,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "*", Resource: "deployments", Subresource: "*", Version: "*", Name: "test", Verb: "*", Namespace: "kube-system"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/apps/deployments/delete"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/apps/deployments/read"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/apps/deployments/write"}, IsDataAction: true},
			},
		},

		{
			"customResource",
			args{
				isCrTest:       true,
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "customresources.contoso.io", Resource: "contosoCustomResource", Subresource: "*", Version: "*", Name: "test", Verb: "list"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/customresources/read"}, IsDataAction: true},
			},
		},

		{
			"crResourceIsStar",
			args{
				isCrTest:       true,
				isWildcardTest: true,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "customresources.contoso.io", Resource: "*", Subresource: "*", Version: "*", Name: "test", Verb: "get"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/customresources/read"}, IsDataAction: true},
			},
		},

		{
			"crVerbIsStar",
			args{
				isCrTest:       true,
				isWildcardTest: true,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "customresources.contoso.io", Resource: "contosoCustomResource", Subresource: "*", Version: "*", Name: "test", Verb: "*"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/customresources/read"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/customresources/write"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/customresources/delete"}, IsDataAction: true},
			},
		},

		{
			"crResourceAndVerbIsStar",
			args{
				isCrTest:       true,
				isWildcardTest: true,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "customresources.contoso.io", Resource: "*", Subresource: "*", Version: "*", Name: "test", Verb: "*"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/customresources/read"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/customresources/write"}, IsDataAction: true},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/customresources/delete"}, IsDataAction: true},
			},
		},

		{
			"customResourceBuiltinAPI",
			args{
				isCrTest:       true,
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "apps", Resource: "aCustomResource", Subresource: "status", Version: "v1", Name: "test", Verb: "get"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/customresources/read"}, IsDataAction: true},
			},
		},

		{
			"subresourceLogs",
			args{
				isSubresTest:   true,
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "pods", Subresource: "logs", Version: "*", Name: "test", Verb: "get"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/read"}, IsDataAction: true, Attributes: map[string]string{subresourceAttr: "logs"}},
			},
		},

		{
			"subresourceScale",
			args{
				isSubresTest:   true,
				isWildcardTest: false,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "deployments", Subresource: "scale", Version: "*", Name: "test", Verb: "update"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/deployments/write"}, IsDataAction: true, Attributes: map[string]string{subresourceAttr: "scale"}},
			},
		},

		{
			"subresourceVerbIsStar",
			args{
				isSubresTest:   true,
				isWildcardTest: true,
				subRevReq: &authzv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authzv1.ResourceAttributes{Group: "", Resource: "pods", Subresource: "logs", Version: "*", Name: "test", Verb: "*"},
				}, clusterType: aksClusterType,
			},
			[]azureutils.AuthorizationActionInfo{
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/read"}, IsDataAction: true, Attributes: map[string]string{subresourceAttr: "logs"}},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/write"}, IsDataAction: true, Attributes: map[string]string{subresourceAttr: "logs"}},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/delete"}, IsDataAction: true, Attributes: map[string]string{subresourceAttr: "logs"}},
				{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/pods/exec/action"}, IsDataAction: true, Attributes: map[string]string{subresourceAttr: "logs"}},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setStoredOperationsMap(t, createOperationsMap(tt.args.clusterType))

			ctx := context.Background()
			got, _ := getDataActions(ctx, tt.args.subRevReq, tt.args.clusterType, tt.args.isCrTest, tt.args.isSubresTest)
			if !tt.args.isWildcardTest {
				if !reflect.DeepEqual(got[0].AuthorizationEntity, tt.want[0].AuthorizationEntity) {
					t.Errorf("getDataActions() = %v, want %v", got, tt.want)
				}

				for key, value := range tt.want[0].Attributes {
					if got[0].Attributes[key] != value {
						t.Errorf("getDataActions() Attributes [%v]: got \"%v\", want \"%v\"", key, got[0].Attributes[key], value)
						break
					}
				}
			} else {
				gotSet := createSet(got)
				wantSet := createSet(tt.want)
				if len(gotSet) != len(wantSet) {
					t.Errorf("getDataActions() Length is not equal got = %d, want %d", len(got), len(tt.want))
				}

				for authinfo := range gotSet {
					if _, ok := wantSet[authinfo]; !ok {
						t.Errorf("getDataActions() = %v, want %v", got, tt.want)
						break
					}
					gotAttr := gotSet[authinfo].Attributes
					wantAttr := wantSet[authinfo].Attributes
					for key, value := range wantAttr {
						if gotAttr[key] != value {
							t.Errorf("getDataActions() Attributes [%v]: got \"%v\", want \"%v\"", key, gotAttr[key], value)
							break
						}
					}
				}
			}
		})
	}
}

func Test_getDataActions_wildcardWithEmptyOperationsMap(t *testing.T) {
	setStoredOperationsMap(t, azureutils.NewOperationsMap())

	tests := []struct {
		name string
		spec *authzv1.SubjectAccessReviewSpec
	}{
		{
			name: "wildcard resource",
			spec: &authzv1.SubjectAccessReviewSpec{
				ResourceAttributes: &authzv1.ResourceAttributes{
					Verb:      "create",
					Namespace: "kube-system",
					Resource:  "*",
				},
			},
		},
		{
			name: "wildcard verb",
			spec: &authzv1.SubjectAccessReviewSpec{
				ResourceAttributes: &authzv1.ResourceAttributes{
					Verb:     "*",
					Resource: "pods",
				},
			},
		},
		{
			name: "wildcard group",
			spec: &authzv1.SubjectAccessReviewSpec{
				ResourceAttributes: &authzv1.ResourceAttributes{
					Verb:     "get",
					Resource: "pods",
					Group:    "*",
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			got, err := getDataActions(ctx, tt.spec, "Microsoft.ContainerService/managedClusters", false, false)

			assert.Nil(t, got, "expected nil actions for wildcard with empty operations map")
			assert.Error(t, err)
			assert.Contains(t, err.Error(), "operations map not populated")

			var codeErr errutils.HttpStatusCode
			assert.True(t, errors.As(err, &codeErr), "error should implement HttpStatusCode")
			assert.Equal(t, http.StatusBadRequest, codeErr.Code(), "error should carry 400 status code")
		})
	}
}

func createSet(authinfos []azureutils.AuthorizationActionInfo) map[azureutils.AuthorizationEntity]azureutils.AuthorizationActionInfo {
	set := make(map[azureutils.AuthorizationEntity]azureutils.AuthorizationActionInfo)
	for _, elem := range authinfos {
		set[elem.AuthorizationEntity] = elem
	}
	return set
}

func Test_getNameSpaceScope(t *testing.T) {
	req := authzv1.SubjectAccessReviewSpec{ResourceAttributes: nil}
	want := false
	got, str := getNameSpaceScope(&req, false)
	if got || str != "" {
		t.Errorf("Want:%v, got:%v", want, got)
	}

	req = authzv1.SubjectAccessReviewSpec{
		ResourceAttributes: &authzv1.ResourceAttributes{Namespace: ""},
	}
	want = false
	got, str = getNameSpaceScope(&req, false)
	if got || str != "" {
		t.Errorf("Want:%v, got:%v", want, got)
	}

	req = authzv1.SubjectAccessReviewSpec{
		ResourceAttributes: &authzv1.ResourceAttributes{Namespace: "dev"},
	}
	outputstring := "namespaces/dev"
	want = true
	got, str = getNameSpaceScope(&req, false)
	if !got || str != outputstring {
		t.Errorf("Want:%v - %s, got: %v - %s", want, outputstring, got, str)
	}
}

func Test_getNameSpaceScopeUsingNewNsFormat(t *testing.T) {
	req := authzv1.SubjectAccessReviewSpec{ResourceAttributes: nil}
	want := false
	got, str := getNameSpaceScope(&req, true)
	if got || str != "" {
		t.Errorf("Want:%v, got:%v", want, got)
	}

	req = authzv1.SubjectAccessReviewSpec{
		ResourceAttributes: &authzv1.ResourceAttributes{Namespace: ""},
	}
	want = false
	got, str = getNameSpaceScope(&req, true)
	if got || str != "" {
		t.Errorf("Want:%v, got:%v", want, got)
	}

	req = authzv1.SubjectAccessReviewSpec{
		ResourceAttributes: &authzv1.ResourceAttributes{Namespace: "dev"},
	}
	outputstring := "/providers/Microsoft.KubernetesConfiguration/namespaces/dev"
	want = true
	got, str = getNameSpaceScope(&req, true)
	if !got || str != outputstring {
		t.Errorf("Want:%v - %s, got: %v - %s", want, outputstring, got, str)
	}
}

func Test_prepareCheckAccessRequestBody(t *testing.T) {
	req := &authzv1.SubjectAccessReviewSpec{Extra: nil}
	clusterType := aksClusterType
	createOperationsMap(clusterType)
	wantErr := errors.New("oid info not sent from authenticatoin module")

	ctx := context.Background()
	got, gotErr := prepareCheckAccessRequestBody(ctx, req, clusterType, resourceId, false, true, false)

	if got != nil && gotErr != wantErr {
		t.Errorf("Want:%v WantErr:%v, got:%v, gotErr:%v", nil, wantErr, got, gotErr)
	}

	req = &authzv1.SubjectAccessReviewSpec{Extra: map[string]authzv1.ExtraValue{"oid": {"test"}}}
	clusterType = "arc"
	wantErr = errors.New("oid info sent from authenticatoin module is not valid")

	got, gotErr = prepareCheckAccessRequestBody(ctx, req, clusterType, resourceId, false, true, false)

	if got != nil && gotErr != wantErr {
		t.Errorf("Want:%v WantErr:%v, got:%v, gotErr:%v", nil, wantErr, got, gotErr)
	}
}

func Test_prepareCheckAccessRequestBodyWithNamespace(t *testing.T) {
	dummyUuid := uuid.New()
	req := &authzv1.SubjectAccessReviewSpec{ResourceAttributes: &authzv1.ResourceAttributes{Namespace: "dev"}, Extra: map[string]authzv1.ExtraValue{"oid": {dummyUuid.String()}}}
	clusterType := aksClusterType
	createOperationsMap(clusterType)

	// testing with new ns scope format
	var want string = "resourceId/providers/Microsoft.KubernetesConfiguration/namespaces/dev"

	ctx := context.Background()
	got, gotErr := prepareCheckAccessRequestBody(ctx, req, clusterType, resourceId, true, true, false)

	if got == nil {
		t.Errorf("Want: not nil Got: nil, gotErr:%v", gotErr)
	}

	if got != nil && got[0].Resource.Id != want {
		t.Errorf("Want:%v, got:%v", want, got)
	}

	// testing with the old namespace format
	want = "resourceId/namespaces/dev"

	got, gotErr = prepareCheckAccessRequestBody(ctx, req, clusterType, resourceId, false, true, false)
	if got == nil {
		t.Errorf("Want: not nil Got: nil, gotErr:%v", gotErr)
	}

	if got != nil && got[0].Resource.Id != want {
		t.Errorf("Want:%v, got:%v", want, got)
	}
}

func Test_prepareCheckAccessRequestBodyWithCustomResource(t *testing.T) {
	req := &authzv1.SubjectAccessReviewSpec{
		ResourceAttributes: &authzv1.ResourceAttributes{
			Namespace: "dev",
			Group:     "customresources.contoso.io",
			Resource:  "contosoCustomResource",
			Version:   "v1",
			Name:      "test",
			Verb:      "get",
		},
		Extra: map[string]authzv1.ExtraValue{
			"oid": {
				uuid.NewString(),
			},
		},
	}
	clusterType := aksClusterType
	setStoredOperationsMap(t, createOperationsMap(clusterType))

	ctx := context.Background()
	got, _ := prepareCheckAccessRequestBody(ctx, req, clusterType, resourceId, false, true, false)

	if got == nil {
		t.Errorf("Want: not nil Got: nil")
	}

	if got[0].Actions[0].AuthorizationEntity.Id != "aks/customresources/read" {
		t.Errorf("Want:%v, got:%v", "aks/customresources/read", got[0].Actions[0].AuthorizationEntity.Id)
	}

	if _, found := got[0].Actions[0].Attributes["Microsoft.ContainerService/managedClusters/customResources:kind"]; !found {
		t.Errorf("Microsoft.ContainerService/managedClusters/customResources:kind Attribute is not present")
	}

	if _, found := got[0].Actions[0].Attributes["Microsoft.ContainerService/managedClusters/customResources:group"]; !found {
		t.Errorf("Microsoft.ContainerService/managedClusters/customResources:group Attribute is not present")
	}
}

// Without discovery the operations map is empty, so a custom resource keeps the per-apiGroup DataAction and no attributes.
func Test_prepareCheckAccessRequestBodyWithCustomResourceOperationsMapEmpty(t *testing.T) {
	req := &authzv1.SubjectAccessReviewSpec{
		ResourceAttributes: &authzv1.ResourceAttributes{
			Namespace: "dev",
			Group:     "customresources.contoso.io",
			Resource:  "contosoCustomResource",
			Version:   "v1",
			Name:      "test",
			Verb:      "get",
		},
		Extra: map[string]authzv1.ExtraValue{
			"oid": {
				uuid.NewString(),
			},
		},
	}
	clusterType := aksClusterType

	setStoredOperationsMap(t, azureutils.OperationsMap{})

	ctx := context.Background()
	got, _ := prepareCheckAccessRequestBody(ctx, req, clusterType, resourceId, false, true, false)

	if got == nil {
		t.Errorf("Want: not nil Got: nil")
	}

	if got[0].Actions[0].AuthorizationEntity.Id != "aks/customresources.contoso.io/contosoCustomResource/read" {
		t.Errorf("Want:%v, got:%v", "aks/customresources.contoso.io/contosoCustomResource/read", got[0].Actions[0].AuthorizationEntity.Id)
	}
}

// The explicit opt-out keeps the per-apiGroup DataAction, which carries no customResources attributes.
func Test_prepareCheckAccessRequestBodyWithCustomResourceTypeCheckDisabled(t *testing.T) {
	req := &authzv1.SubjectAccessReviewSpec{
		ResourceAttributes: &authzv1.ResourceAttributes{
			Namespace: "dev",
			Group:     "customresources.contoso.io",
			Resource:  "contosoCustomResource",
			Version:   "v1",
			Name:      "test",
			Verb:      "get",
		},
		Extra: map[string]authzv1.ExtraValue{
			"oid": {
				uuid.NewString(),
			},
		},
	}
	clusterType := aksClusterType
	operationsMap := createOperationsMap(clusterType)
	setStoredOperationsMap(t, operationsMap)

	ctx := context.Background()
	got, _ := prepareCheckAccessRequestBody(ctx, req, clusterType, resourceId, false, false, false)

	if got == nil {
		t.Errorf("Want: not nil Got: nil")
	}

	if got[0].Actions[0].AuthorizationEntity.Id != "aks/customresources.contoso.io/contosoCustomResource/read" {
		t.Errorf("Want:%v, got:%v", "aks/customresources.contoso.io/contosoCustomResource/read", got[0].Actions[0].AuthorizationEntity.Id)
	}
}

// Checks attribute values, not just keys, so a condition can deny a request for another group's resource.
func Test_prepareCheckAccessRequestBodyCustomResourceConditionIsEvaluable(t *testing.T) {
	tests := []struct {
		name       string
		group      string
		resource   string
		verb       string
		wantAction string
	}{
		{"inConditionRead", alphaGroup, alphaKind, "get", "aks/customresources/read"},
		{"inConditionList", alphaGroup, alphaKind, "list", "aks/customresources/read"},
		{"outOfConditionRead", betaGroup, betaKind, "get", "aks/customresources/read"},
		{"outOfConditionPatch", betaGroup, betaKind, verbPatch, "aks/customresources/write"},
		{"outOfConditionCreate", betaGroup, betaKind, "create", "aks/customresources/write"},
		{"outOfConditionDelete", betaGroup, betaKind, "delete", "aks/customresources/delete"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := &authzv1.SubjectAccessReviewSpec{
				ResourceAttributes: &authzv1.ResourceAttributes{
					Namespace: "dev",
					Group:     tt.group,
					Resource:  tt.resource,
					Version:   "v1",
					Verb:      tt.verb,
				},
				Extra: map[string]authzv1.ExtraValue{"oid": {uuid.NewString()}},
			}

			clusterType := aksClusterType
			setStoredOperationsMap(t, createOperationsMap(clusterType))

			got, err := prepareCheckAccessRequestBody(context.Background(), req, clusterType, resourceId, false, true, false)
			if err != nil {
				t.Fatalf("prepareCheckAccessRequestBody returned error: %v", err)
			}
			if len(got) == 0 || len(got[0].Actions) == 0 {
				t.Fatalf("Want: at least one action, got: %v", got)
			}

			action := got[0].Actions[0]
			if action.AuthorizationEntity.Id != tt.wantAction {
				t.Errorf("action Id: want %q, got %q", tt.wantAction, action.AuthorizationEntity.Id)
			}
			if got := action.Attributes[customResourceGroupAttr]; got != tt.group {
				t.Errorf("%s: want %q, got %q", customResourceGroupAttr, tt.group, got)
			}
			if got := action.Attributes[customResourceKindAttr]; got != tt.resource {
				t.Errorf("%s: want %q, got %q", customResourceKindAttr, tt.resource, got)
			}
		})
	}
}

// A built-in in the operations map keeps its own DataAction and gains no customResources attributes.
func Test_prepareCheckAccessRequestBodyBuiltInResourceIsUnaffected(t *testing.T) {
	req := &authzv1.SubjectAccessReviewSpec{
		ResourceAttributes: &authzv1.ResourceAttributes{
			Namespace: "dev",
			Group:     "apps",
			Resource:  "deployments",
			Version:   "v1",
			Verb:      "get",
		},
		Extra: map[string]authzv1.ExtraValue{"oid": {uuid.NewString()}},
	}

	clusterType := aksClusterType
	setStoredOperationsMap(t, createOperationsMap(clusterType))

	got, err := prepareCheckAccessRequestBody(context.Background(), req, clusterType, resourceId, false, true, false)
	if err != nil {
		t.Fatalf("prepareCheckAccessRequestBody returned error: %v", err)
	}
	if len(got) == 0 || len(got[0].Actions) == 0 {
		t.Fatalf("Want: at least one action, got: %v", got)
	}

	action := got[0].Actions[0]
	if want := "aks/apps/deployments/read"; action.AuthorizationEntity.Id != want {
		t.Errorf("action Id: want %q, got %q", want, action.AuthorizationEntity.Id)
	}
	if len(action.Attributes) != 0 {
		t.Errorf("built-in resource must carry no customResources attributes, got %v", action.Attributes)
	}
}

func Test_prepareCheckAccessRequestBodyWithCustomResourceAndStars(t *testing.T) {
	req := &authzv1.SubjectAccessReviewSpec{
		ResourceAttributes: &authzv1.ResourceAttributes{
			Namespace: "dev",
			Group:     "customresources.contoso.io",
			Resource:  "*",
			Version:   "v1",
			Name:      "test",
			Verb:      "*",
		},
		Extra: map[string]authzv1.ExtraValue{
			"oid": {
				uuid.NewString(),
			},
		},
	}
	clusterType := aksClusterType
	operationsMap := createOperationsMap(clusterType)
	setStoredOperationsMap(t, operationsMap)

	ctx := context.Background()
	got, _ := prepareCheckAccessRequestBody(ctx, req, clusterType, resourceId, false, true, false)

	if got == nil {
		t.Errorf("Want: not nil Got: nil")
	}

	customResourceActions := []azureutils.AuthorizationActionInfo{
		{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/customresources/read"}, IsDataAction: true, Attributes: map[string]string{
			customResourceKindAttr:  "*",
			customResourceGroupAttr: "customresources.contoso.io",
		}},
		{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/customresources/write"}, IsDataAction: true, Attributes: map[string]string{
			customResourceKindAttr:  "*",
			customResourceGroupAttr: "customresources.contoso.io",
		}},
		{AuthorizationEntity: azureutils.AuthorizationEntity{Id: "aks/customresources/delete"}, IsDataAction: true, Attributes: map[string]string{
			customResourceKindAttr:  "*",
			customResourceGroupAttr: "customresources.contoso.io",
		}},
	}

	if len(got[0].Actions) != len(customResourceActions) {
		t.Errorf("Expected %d actions, got %d", len(customResourceActions), len(got))
	}

	for i := range customResourceActions {
		if !reflect.DeepEqual(got[0].Actions[i].Attributes, customResourceActions[i].Attributes) {
			t.Errorf("Expected action %v, got %v", customResourceActions[i].AuthorizationEntity.Id, got[0].Actions[i].AuthorizationEntity.Id)
		}
	}
}

func Test_prepareCheckAccessRequestBodyWithFleetMembers(t *testing.T) {
	id := uuid.New()
	fleetResourceID := "/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/testResourceGroup/providers/Microsoft.ContainerService/fleets/my-fleet"

	tests := []struct {
		name         string
		req          *authzv1.SubjectAccessReviewSpec
		clusterType  string
		resourceID   string
		wantResource string
		wantActions  []string
	}{
		{
			name: "fleet members without namespace",
			req: &authzv1.SubjectAccessReviewSpec{
				ResourceAttributes: &authzv1.ResourceAttributes{
					Group:    "",
					Resource: "nodes",
					Verb:     "get",
				},
				Extra: map[string]authzv1.ExtraValue{"oid": {id.String()}},
			},
			clusterType:  fleetMembers,
			resourceID:   fleetResourceID,
			wantResource: fleetResourceID,
			wantActions:  []string{"Microsoft.ContainerService/fleets/members/nodes/read"},
		},
		{
			name: "fleet members with namespace",
			req: &authzv1.SubjectAccessReviewSpec{
				ResourceAttributes: &authzv1.ResourceAttributes{
					Namespace: "dev",
					Group:     "",
					Resource:  "pods",
					Verb:      "create",
				},
				Extra: map[string]authzv1.ExtraValue{"oid": {id.String()}},
			},
			clusterType: fleetMembers,
			resourceID:  fleetResourceID,
			// prepareCheckAccessRequestBody only generates 'namespaces'
			// CheckAccess retrofits the resource ID subsequently after calling this function.
			wantResource: fleetResourceID + "/namespaces/dev",
			wantActions:  []string{"Microsoft.ContainerService/fleets/members/pods/write"},
		},
		{
			name: "fleet members with delete verb",
			req: &authzv1.SubjectAccessReviewSpec{
				ResourceAttributes: &authzv1.ResourceAttributes{
					Namespace: "prod",
					Group:     "",
					Resource:  "deployments",
					Verb:      "delete",
				},
				Extra: map[string]authzv1.ExtraValue{"oid": {id.String()}},
			},
			clusterType:  fleetMembers,
			resourceID:   fleetResourceID,
			wantResource: fleetResourceID + "/namespaces/prod",
			wantActions:  []string{"Microsoft.ContainerService/fleets/members/deployments/delete"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			got, gotErr := prepareCheckAccessRequestBody(ctx, tt.req, tt.clusterType, tt.resourceID, false, false, false)

			if gotErr != nil {
				t.Errorf("Unexpected error: %v", gotErr)
				return
			}

			if len(got) == 0 {
				t.Error("Expected non-empty result")
				return
			}

			// Verify Resource.Id
			if got[0].Resource.Id != tt.wantResource {
				t.Errorf("Resource.Id: want %q, got %q", tt.wantResource, got[0].Resource.Id)
			}

			// Verify Actions
			if len(got[0].Actions) != len(tt.wantActions) {
				t.Errorf("Actions count: want %d, got %d", len(tt.wantActions), len(got[0].Actions))
				return
			}

			for i, wantAction := range tt.wantActions {
				if got[0].Actions[i].AuthorizationEntity.Id != wantAction {
					t.Errorf("Action[%d]: want %q, got %q", i, wantAction, got[0].Actions[i].AuthorizationEntity.Id)
				}

				// Verify IsDataAction is true for fleet members
				if !got[0].Actions[i].IsDataAction {
					t.Errorf("Action[%d].IsDataAction: want true, got false", i)
				}
			}

			// Verify Subject.Attributes.ObjectId is set
			if got[0].Subject.Attributes.ObjectId != id.String() {
				t.Errorf("Subject.Attributes.ObjectId: want %q, got %q", id.String(), got[0].Subject.Attributes.ObjectId)
			}
		})
	}
}

func Test_prepareCheckAccessRequestBodyWithSubresource(t *testing.T) {
	req := &authzv1.SubjectAccessReviewSpec{
		ResourceAttributes: &authzv1.ResourceAttributes{
			Namespace:   "dev",
			Group:       "",
			Resource:    "pods",
			Subresource: "logs",
			Version:     "v1",
			Name:        "test",
			Verb:        "get",
		},
		Extra: map[string]authzv1.ExtraValue{
			"oid": {
				uuid.NewString(),
			},
		},
	}
	clusterType := aksClusterType
	createOperationsMap(clusterType)

	got, _ := prepareCheckAccessRequestBody(context.Background(), req, clusterType, resourceId, false, false, true)

	if got == nil {
		t.Errorf("Want: not nil Got: nil")
	}

	if got[0].Actions[0].AuthorizationEntity.Id != "aks/pods/read" {
		t.Errorf("Want:%v, got:%v", "aks/pods/read", got[0].Actions[0].AuthorizationEntity.Id)
	}

	value, found := got[0].Actions[0].Attributes[subresourceAttr]
	wantSubres := "logs"

	if !found {
		t.Errorf("%v attribute is not present", subresourceAttr)
	} else if value != wantSubres {
		t.Errorf("Subresource attribute - want: %v, got: %v", wantSubres, value)
	}
}

func Test_prepareCheckAccessRequestBodyWithSubresourceDisabled(t *testing.T) {
	req := &authzv1.SubjectAccessReviewSpec{
		ResourceAttributes: &authzv1.ResourceAttributes{
			Namespace:   "dev",
			Group:       "",
			Resource:    "pods",
			Subresource: "logs",
			Version:     "v1",
			Name:        "test",
			Verb:        "get",
		},
		Extra: map[string]authzv1.ExtraValue{
			"oid": {
				uuid.NewString(),
			},
		},
	}
	clusterType := aksClusterType
	createOperationsMap(clusterType)

	got, _ := prepareCheckAccessRequestBody(context.Background(), req, clusterType, resourceId, false, false, false)

	if got == nil {
		t.Errorf("Want: not nil Got: nil")
	}

	if got[0].Actions[0].AuthorizationEntity.Id != "aks/pods/read" {
		t.Errorf("Want:%v, got:%v", "aks/pods/read", got[0].Actions[0].AuthorizationEntity.Id)
	}

	if _, found := got[0].Actions[0].Attributes[subresourceAttr]; found {
		t.Errorf("%v attribute is present when it should not", subresourceAttr)
	}
}

// Cache keys are SHA-256 digests, so the tests below assert invariants rather
// than literal key strings: asserting a hardcoded digest would only restate the
// implementation.

const (
	cacheKeyTestUser  = "alpha@bing.com"
	cacheKeyTestGroup = "apps"
)

const (
	cacheKeyTestOID            = "4b0c5f3e-2a71-4d9b-8e16-7f3a9c2d5e81"
	cacheKeyTestOtherOID       = "9d2e7a14-6b3f-4c85-a0d9-1e5b8f4c3a27"
	cacheKeyTestSecurityGroupA = "1f6a2b9c-3d4e-4f50-8a61-b7c8d9e0f123"
	cacheKeyTestSecurityGroupB = "7e5d4c3b-2a19-4087-9f6e-5d4c3b2a1908"
)

// cacheKeyDigestPattern matches the hashed portion of a cache key.
var cacheKeyDigestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// cacheKeyCase is one input to getResultCacheKey.
type cacheKeyCase struct {
	name                      string
	subRevReq                 *authzv1.SubjectAccessReviewSpec
	allowSubresourceTypeCheck bool
}

// cacheKeyDistinctCases returns requests whose cache keys must all differ. It
// covers the field encodings that a joined key rendered ambiguous: the "-"
// placeholder that an empty namespace or group used to be mapped onto, a user
// name carrying the "/" separator, and a namespace/group pair whose boundary can
// be shifted without changing their concatenation.
func cacheKeyDistinctCases() []cacheKeyCase {
	resourceCase := func(name, user, namespace, group string) cacheKeyCase {
		return cacheKeyCase{
			name: name,
			subRevReq: &authzv1.SubjectAccessReviewSpec{
				User: user,
				ResourceAttributes: &authzv1.ResourceAttributes{
					Namespace: namespace, Group: group, Resource: "pods", Verb: "get",
				},
			},
		}
	}

	subresourceCase := func(name string, allowSubresourceTypeCheck bool) cacheKeyCase {
		return cacheKeyCase{
			name: name,
			subRevReq: &authzv1.SubjectAccessReviewSpec{
				User: cacheKeyTestUser,
				ResourceAttributes: &authzv1.ResourceAttributes{
					Namespace: "sub", Resource: "pods", Subresource: "logs", Verb: "get",
				},
			},
			allowSubresourceTypeCheck: allowSubresourceTypeCheck,
		}
	}

	return append([]cacheKeyCase{
		resourceCase("empty namespace", cacheKeyTestUser, "", cacheKeyTestGroup),
		resourceCase("namespace equal to the former empty placeholder", cacheKeyTestUser, "-", cacheKeyTestGroup),
		resourceCase("empty group", cacheKeyTestUser, "dev", ""),
		resourceCase("group equal to the former empty placeholder", cacheKeyTestUser, "dev", "-"),
		resourceCase("namespace and group split as ab|c", cacheKeyTestUser, "ab", "c"),
		resourceCase("namespace and group split as a|bc", cacheKeyTestUser, "a", "bc"),
		resourceCase("user carrying the separator, short namespace", "a/b", "c", cacheKeyTestGroup),
		resourceCase("user without the separator, long namespace", "a", "b/c", cacheKeyTestGroup),
		subresourceCase("subresource check disabled", false),
		subresourceCase("subresource check enabled", true),
		// An unsafe subresource resolves to its own action, so it must not share
		// the parent's cache entry even though the subresource is not on the key.
		{
			name: "parent resource without a subresource",
			subRevReq: &authzv1.SubjectAccessReviewSpec{
				User: cacheKeyTestUser,
				ResourceAttributes: &authzv1.ResourceAttributes{
					Namespace: "sub", Resource: "serviceaccounts", Verb: "create",
				},
			},
		},
		{
			name: "unsafe subresource of that parent resource",
			subRevReq: &authzv1.SubjectAccessReviewSpec{
				User: cacheKeyTestUser,
				ResourceAttributes: &authzv1.ResourceAttributes{
					Namespace: "sub", Resource: "serviceaccounts", Subresource: "token", Verb: "create",
				},
			},
		},
		{
			name: "resource request",
			subRevReq: &authzv1.SubjectAccessReviewSpec{
				User: cacheKeyTestUser,
				ResourceAttributes: &authzv1.ResourceAttributes{
					Namespace: "shape", Group: cacheKeyTestGroup, Resource: "deployments", Verb: "get",
				},
			},
		},
		{
			name: "non-resource request",
			subRevReq: &authzv1.SubjectAccessReviewSpec{
				User:                  cacheKeyTestUser,
				NonResourceAttributes: &authzv1.NonResourceAttributes{Path: "/healthz", Verb: "get"},
			},
		},
		{
			name:      "neither resource nor non-resource attributes",
			subRevReq: &authzv1.SubjectAccessReviewSpec{User: cacheKeyTestUser},
		},
	}, cacheKeyIdentityCases()...)
}

// cacheKeyIdentityCases returns one user's requests whose identity fields differ.
func cacheKeyIdentityCases() []cacheKeyCase {
	shapes := []struct {
		name string
		spec authzv1.SubjectAccessReviewSpec
	}{
		{"resource request", authzv1.SubjectAccessReviewSpec{ResourceAttributes: &authzv1.ResourceAttributes{
			Namespace: "shape", Group: cacheKeyTestGroup, Resource: "deployments", Verb: "get",
		}}},
		{"non-resource request", authzv1.SubjectAccessReviewSpec{
			NonResourceAttributes: &authzv1.NonResourceAttributes{Path: "/healthz", Verb: "get"},
		}},
		{"request without attributes", authzv1.SubjectAccessReviewSpec{}},
	}

	var cases []cacheKeyCase
	for _, shape := range shapes {
		identityCase := func(variant, uid string, oids, groups []string) cacheKeyCase {
			spec := shape.spec
			spec.User, spec.UID, spec.Groups = cacheKeyTestUser, uid, groups
			spec.Extra = map[string]authzv1.ExtraValue{"oid": oids}
			return cacheKeyCase{name: shape.name + " with " + variant, subRevReq: &spec}
		}
		cases = append(
			cases,
			identityCase("an oid", "", []string{cacheKeyTestOID}, nil),
			identityCase("another oid", "", []string{cacheKeyTestOtherOID}, nil),
			identityCase("two oids", "", []string{cacheKeyTestOID, cacheKeyTestOtherOID}, nil),
			identityCase("two oids in the other order", "", []string{cacheKeyTestOtherOID, cacheKeyTestOID}, nil),
			identityCase("a repeated oid", "", []string{cacheKeyTestOID, cacheKeyTestOID}, nil),
			identityCase("an empty value before the oid", "", []string{"", cacheKeyTestOID}, nil),
			identityCase("an oid and a valid group", "", []string{cacheKeyTestOID}, []string{cacheKeyTestSecurityGroupA}),
			identityCase("an oid and another valid group", "", []string{cacheKeyTestOID}, []string{cacheKeyTestSecurityGroupB}),
			identityCase("an oid and two valid groups", "", []string{cacheKeyTestOID},
				[]string{cacheKeyTestSecurityGroupA, cacheKeyTestSecurityGroupB}),
			identityCase("an oid and a UID", "uid-1", []string{cacheKeyTestOID}, nil),
			identityCase("the oid moved into the groups", "", nil, []string{cacheKeyTestOID}),
		)
	}
	return cases
}

// Test_getResultCacheKey_distinctRequestsGetDistinctKeys asserts that requests
// which must not share a cached decision also do not share a cache key.
func Test_getResultCacheKey_distinctRequestsGetDistinctKeys(t *testing.T) {
	cases := cacheKeyDistinctCases()
	seen := make(map[string]string, len(cases))

	for _, tt := range cases {
		got := getResultCacheKey(tt.subRevReq, tt.allowSubresourceTypeCheck)
		if previous, collides := seen[got]; collides {
			t.Errorf("%q and %q share cache key %q", previous, tt.name, got)
			continue
		}
		seen[got] = tt.name
	}
}

// Test_getResultCacheKey_isDeterministic asserts the key depends only on the
// request, so a cached decision stays reachable across calls.
func Test_getResultCacheKey_isDeterministic(t *testing.T) {
	for _, tt := range cacheKeyDistinctCases() {
		t.Run(tt.name, func(t *testing.T) {
			want := getResultCacheKey(tt.subRevReq, tt.allowSubresourceTypeCheck)
			for i := 0; i < 3; i++ {
				if got := getResultCacheKey(tt.subRevReq, tt.allowSubresourceTypeCheck); got != want {
					t.Errorf("getResultCacheKey() repeat %d = %q, want %q", i, got, want)
				}
			}
		})
	}
}

// Test_getResultCacheKey_isUserNamespaced asserts every key is a hex digest
// suffixed with the un-hashed user name. Because the digest is fixed width, the
// suffix boundary is unambiguous and keys of two different users can never be
// equal, which confines any digest collision to a single user's own keys.
func Test_getResultCacheKey_isUserNamespaced(t *testing.T) {
	for _, tt := range cacheKeyDistinctCases() {
		t.Run(tt.name, func(t *testing.T) {
			got := getResultCacheKey(tt.subRevReq, tt.allowSubresourceTypeCheck)

			suffix := "/" + tt.subRevReq.User
			if !strings.HasSuffix(got, suffix) {
				t.Fatalf("getResultCacheKey() = %q, want suffix %q", got, suffix)
			}

			digest := strings.TrimSuffix(got, suffix)
			if !cacheKeyDigestPattern.MatchString(digest) {
				t.Errorf("getResultCacheKey() digest = %q, want 64 lowercase hex characters", digest)
			}
		})
	}
}

// Test_getResultCacheKey_readVerbsShareCacheKey pins the cache hit semantics that
// the key must preserve: get, list and watch all map to the "read" action and so
// share one entry. It fails if the key is ever derived from the raw verb.
func Test_getResultCacheKey_readVerbsShareCacheKey(t *testing.T) {
	readVerbs := []string{"list", "watch"}

	for _, allowSubresourceTypeCheck := range []bool{false, true} {
		resourceKey := func(verb string) string {
			return getResultCacheKey(&authzv1.SubjectAccessReviewSpec{
				User: cacheKeyTestUser,
				ResourceAttributes: &authzv1.ResourceAttributes{
					Namespace: "dev", Resource: "secrets", Verb: verb,
				},
			}, allowSubresourceTypeCheck)
		}
		nonResourceKey := func(verb string) string {
			return getResultCacheKey(&authzv1.SubjectAccessReviewSpec{
				User:                  cacheKeyTestUser,
				NonResourceAttributes: &authzv1.NonResourceAttributes{Path: "/healthz", Verb: verb},
			}, allowSubresourceTypeCheck)
		}

		for _, keyFor := range []func(string) string{resourceKey, nonResourceKey} {
			want := keyFor("get")
			for _, verb := range readVerbs {
				if got := keyFor(verb); got != want {
					t.Errorf("verb %q (allowSubresourceTypeCheck=%v) key = %q, want the get key %q",
						verb, allowSubresourceTypeCheck, got, want)
				}
			}
			if got := keyFor("delete"); got == want {
				t.Errorf("verb delete (allowSubresourceTypeCheck=%v) must not share the read key %q",
					allowSubresourceTypeCheck, want)
			}
		}
	}
}

// Test_getResultCacheKey_groupsKeyedAsSentToCheckAccess asserts the key sees valid groups as a set.
func Test_getResultCacheKey_groupsKeyedAsSentToCheckAccess(t *testing.T) {
	request := func(groups ...string) *authzv1.SubjectAccessReviewSpec {
		return &authzv1.SubjectAccessReviewSpec{
			User:               cacheKeyTestUser,
			Groups:             groups,
			Extra:              map[string]authzv1.ExtraValue{"oid": {cacheKeyTestOID}},
			ResourceAttributes: &authzv1.ResourceAttributes{Namespace: "dev", Resource: "pods", Verb: "get"},
		}
	}
	want := getResultCacheKey(request(cacheKeyTestSecurityGroupA, cacheKeyTestSecurityGroupB), false)

	reordered := request(cacheKeyTestSecurityGroupB, cacheKeyTestSecurityGroupA)
	if got := getResultCacheKey(reordered, false); got != want {
		t.Errorf("groups in another order: key = %q, want %q", got, want)
	}
	withNonUUID := request(cacheKeyTestSecurityGroupA, "system:authenticated", cacheKeyTestSecurityGroupB)
	if got := getResultCacheKey(withNonUUID, false); got != want {
		t.Errorf("added non-UUID group: key = %q, want %q", got, want)
	}
	withDuplicate := request(cacheKeyTestSecurityGroupA, cacheKeyTestSecurityGroupB, cacheKeyTestSecurityGroupA)
	if got := getResultCacheKey(withDuplicate, false); got != want {
		t.Errorf("duplicate group: key = %q, want %q", got, want)
	}
	if original := []string{cacheKeyTestSecurityGroupB, cacheKeyTestSecurityGroupA}; !reflect.DeepEqual(reordered.Groups, original) {
		t.Errorf("getResultCacheKey() changed the request's Groups to %v, want %v", reordered.Groups, original)
	}
}

// Test_getResultCacheKey_noResourceNonResourceCollision pins that a non-resource path
// whose ".." segments normalize down to a resource's path (e.g. "/apiz/../-/-/secrets")
// does not produce the same cache key as the corresponding resource request (a
// cluster-wide list of secrets), so a decision cached for one request is never served
// for a different one.
func Test_getResultCacheKey_noResourceNonResourceCollision(t *testing.T) {
	const user = "eve@contoso.com"

	// getActionName maps get/list/watch all to "read", and the object name and
	// ResourceRequest flag are not part of the key, so these share one key.
	resourceVariants := []*authzv1.SubjectAccessReviewSpec{
		{User: user, ResourceAttributes: &authzv1.ResourceAttributes{Resource: "secrets", Verb: "list"}},
		{User: user, ResourceAttributes: &authzv1.ResourceAttributes{Resource: "secrets", Verb: "get"}},
		{User: user, ResourceAttributes: &authzv1.ResourceAttributes{Resource: "secrets", Verb: "watch"}},
	}

	// Non-resource paths that path.Clean would normalize onto the secrets key.
	craftedPaths := []string{
		"/apiz/../-/-/secrets",
		"/api/../-/-/secrets",
		"/healthzz/../-/-/secrets",
		"/openapiz/../-/-/secrets",
	}

	for _, allowSubresourceTypeCheck := range []bool{false, true} {
		resourceKeys := make(map[string]struct{})
		for _, r := range resourceVariants {
			resourceKeys[getResultCacheKey(r, allowSubresourceTypeCheck)] = struct{}{}
		}

		nonResourceKeys := make(map[string]string, len(craftedPaths))
		for _, p := range craftedPaths {
			nonRes := &authzv1.SubjectAccessReviewSpec{
				User:                  user,
				NonResourceAttributes: &authzv1.NonResourceAttributes{Path: p, Verb: "get"},
			}
			got := getResultCacheKey(nonRes, allowSubresourceTypeCheck)
			if _, collides := resourceKeys[got]; collides {
				t.Errorf("non-resource path %q (allowSubresourceTypeCheck=%v) collides with a secrets resource cache key: %q",
					p, allowSubresourceTypeCheck, got)
			}
			if previous, collides := nonResourceKeys[got]; collides {
				t.Errorf("non-resource paths %q and %q (allowSubresourceTypeCheck=%v) share cache key %q",
					previous, p, allowSubresourceTypeCheck, got)
				continue
			}
			nonResourceKeys[got] = p
		}
	}
}

func Test_buildCheckAccessURL(t *testing.T) {
	mustCreateURL := func(rawURL string) url.URL {
		t.Helper()

		parsedURL, err := url.Parse(rawURL)
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		return *parsedURL
	}

	const testAzureResourceID = "/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/testResourceGroup/providers/Microsoft.Provider/resourceTypes/resourceName"
	testResourceIDSegCount := len(strings.Split(testAzureResourceID, "/"))

	tests := []struct {
		name          string
		baseURL       url.URL
		resourceID    string
		hasNamespace  bool
		namespacePath string
		want          string
		wantErr       bool
	}{
		// valid test cases
		{
			name:          "valid without namespace",
			baseURL:       mustCreateURL("https://management.azure.com"),
			resourceID:    testAzureResourceID,
			hasNamespace:  false,
			namespacePath: "",
			want:          "https://management.azure.com/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/testResourceGroup/providers/Microsoft.Provider/resourceTypes/resourceName/providers/Microsoft.Authorization/checkaccess?api-version=2018-09-01-preview",
		},
		{
			name:          "valid with namespace",
			baseURL:       mustCreateURL("https://management.azure.com"),
			resourceID:    testAzureResourceID,
			hasNamespace:  true,
			namespacePath: namespaces + "/dev",
			want:          "https://management.azure.com/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/testResourceGroup/providers/Microsoft.Provider/resourceTypes/resourceName/namespaces/dev/providers/Microsoft.Authorization/checkaccess?api-version=2018-09-01-preview",
		},
		{
			name:          "valid with managed namespace",
			baseURL:       mustCreateURL("https://management.azure.com"),
			resourceID:    testAzureResourceID,
			hasNamespace:  true,
			namespacePath: managedNamespaces + "/dev",
			want:          "https://management.azure.com/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/testResourceGroup/providers/Microsoft.Provider/resourceTypes/resourceName/managedNamespaces/dev/providers/Microsoft.Authorization/checkaccess?api-version=2018-09-01-preview",
		},
		{
			name:          "valid with fleet resource ID without namespace",
			baseURL:       mustCreateURL("https://management.azure.com"),
			resourceID:    "/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/testResourceGroup/providers/Microsoft.ContainerService/fleets/my-fleet",
			hasNamespace:  false,
			namespacePath: "",
			want:          "https://management.azure.com/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/testResourceGroup/providers/Microsoft.ContainerService/fleets/my-fleet/providers/Microsoft.Authorization/checkaccess?api-version=2018-09-01-preview",
		},
		{
			name:          "valid with fleet resource ID with managed namespace",
			baseURL:       mustCreateURL("https://management.azure.com"),
			resourceID:    "/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/testResourceGroup/providers/Microsoft.ContainerService/fleets/my-fleet",
			hasNamespace:  true,
			namespacePath: managedNamespaces + "/dev",
			want:          "https://management.azure.com/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/testResourceGroup/providers/Microsoft.ContainerService/fleets/my-fleet/managedNamespaces/dev/providers/Microsoft.Authorization/checkaccess?api-version=2018-09-01-preview",
		},
		{
			name:          "valid with sub resource",
			baseURL:       mustCreateURL("https://management.azure.com"),
			resourceID:    "/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/testResourceGroup/providers/Microsoft.Provider/resourceTypes/resourceName/subResource",
			hasNamespace:  false,
			namespacePath: namespaces + "/dev/pods",
			want:          "https://management.azure.com/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/testResourceGroup/providers/Microsoft.Provider/resourceTypes/resourceName/subResource/providers/Microsoft.Authorization/checkaccess?api-version=2018-09-01-preview",
		},
		{
			name:          "valid with previous set sub path",
			baseURL:       mustCreateURL("https://management.azure.com/test-sub-path"),
			resourceID:    "/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/testResourceGroup/providers/Microsoft.Provider/resourceTypes/resourceName/subResource",
			hasNamespace:  false,
			namespacePath: namespaces + "/dev/pods",
			want:          "https://management.azure.com/test-sub-path/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/testResourceGroup/providers/Microsoft.Provider/resourceTypes/resourceName/subResource/providers/Microsoft.Authorization/checkaccess?api-version=2018-09-01-preview",
		},
		// invalid test cases
		// invariant 1
		{
			name:          "invalid scheme",
			baseURL:       mustCreateURL("http://management.azure.com"),
			resourceID:    testAzureResourceID,
			hasNamespace:  false,
			namespacePath: "",
			wantErr:       true,
		},
		// invariant 2
		{
			name:          "empty resource ID",
			baseURL:       mustCreateURL("https://management.azure.com"),
			resourceID:    "",
			hasNamespace:  false,
			namespacePath: "",
			wantErr:       true,
		},
		// invariant 4
		{
			name:          "path traversal in namespace path",
			baseURL:       mustCreateURL("https://management.azure.com"),
			resourceID:    testAzureResourceID,
			hasNamespace:  true,
			namespacePath: "../",
			wantErr:       true,
		},
		{
			name:          "path traversal in namespace path",
			baseURL:       mustCreateURL("https://management.azure.com/test-sub-path"),
			resourceID:    testAzureResourceID,
			hasNamespace:  true,
			namespacePath: "../",
			wantErr:       true,
		},
		{
			name:          "path traversal in namespace path",
			baseURL:       mustCreateURL("https://management.azure.com"),
			resourceID:    testAzureResourceID,
			hasNamespace:  true,
			namespacePath: strings.Repeat("../", testResourceIDSegCount) + "/dev",
			wantErr:       true,
		},
		{
			name:          "path traversal in namespace path",
			baseURL:       mustCreateURL("https://management.azure.com"),
			resourceID:    testAzureResourceID,
			hasNamespace:  true,
			namespacePath: strings.Repeat("../", testResourceIDSegCount+1) + "/dev",
			wantErr:       true,
		},
		// url encoded input
		{
			name:          "url encoded data",
			baseURL:       mustCreateURL("https://management.azure.com"),
			resourceID:    testAzureResourceID,
			hasNamespace:  true,
			namespacePath: namespaces + "%2E%2E%2F%2E%2E%2Fdev",
			wantErr:       false,
			want:          "https://management.azure.com/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/testResourceGroup/providers/Microsoft.Provider/resourceTypes/resourceName/namespaces%252E%252E%252F%252E%252E%252Fdev/providers/Microsoft.Authorization/checkaccess?api-version=2018-09-01-preview",
		},
		{
			name:          "url encoded data",
			baseURL:       mustCreateURL("https://management.azure.com"),
			resourceID:    testAzureResourceID,
			hasNamespace:  true,
			namespacePath: namespaces + "%2Fdev",
			wantErr:       false,
			want:          "https://management.azure.com/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/testResourceGroup/providers/Microsoft.Provider/resourceTypes/resourceName/namespaces%252Fdev/providers/Microsoft.Authorization/checkaccess?api-version=2018-09-01-preview",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := buildCheckAccessURL(tt.baseURL, tt.resourceID, tt.hasNamespace, tt.namespacePath)
			if tt.wantErr {
				assert.Errorf(t, err, "expect error, but got none. Got: %q", got)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tt.want, got)
			}
		})
	}
}

func Test_ConvertCheckAccessResponse_EmptyDecisionList(t *testing.T) {
	tests := []struct {
		name        string
		body        string
		wantErr     bool
		wantAllowed bool
		wantDenied  bool
	}{
		{
			name:    "empty decision array fails closed instead of panicking",
			body:    `[]`,
			wantErr: true,
		},
		{
			name:    "null decision list fails closed instead of panicking",
			body:    `null`,
			wantErr: true,
		},
		{
			name:        "single allowed decision is still allowed",
			body:        `[{"accessDecision":"Allowed","actionId":"Microsoft.ContainerService/managedClusters/pods/read","isDataAction":true,"roleAssignment":{"id":"ra-1","roleDefinitionId":"rd-1"}}]`,
			wantAllowed: true,
		},
		{
			name:       "single denied decision is still denied",
			body:       `[{"accessDecision":"NotAllowed","actionId":"Microsoft.ContainerService/managedClusters/pods/write","isDataAction":true}]`,
			wantDenied: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ConvertCheckAccessResponse(context.Background(), "testuser", []byte(tt.body))
			if tt.wantErr {
				assert.Error(t, err)
				assert.Nil(t, got)
				return
			}
			assert.NoError(t, err)
			assert.NotNil(t, got)
			assert.Equal(t, tt.wantAllowed, got.Allowed)
			assert.Equal(t, tt.wantDenied, got.Denied)
		})
	}
}

func Test_buildCheckAccessV2URL(t *testing.T) {
	tests := []struct {
		name       string
		endpoint   string
		apiVersion string
		want       string
		wantErr    bool
	}{
		{
			name:     "bare regional host gets checkaccess path and default api-version",
			endpoint: "https://westcentralus.authorization.azure.net",
			want:     "https://westcentralus.authorization.azure.net/providers/Microsoft.Authorization/checkaccess?api-version=" + defaultCheckAccessV2APIVersion,
		},
		{
			name:     "trailing slash does not produce a double slash",
			endpoint: "https://westcentralus.authorization.azure.net/",
			want:     "https://westcentralus.authorization.azure.net/providers/Microsoft.Authorization/checkaccess?api-version=" + defaultCheckAccessV2APIVersion,
		},
		{
			name:       "explicit api-version overrides the default",
			endpoint:   "https://eastus2.authorization.azure.net",
			apiVersion: "2099-01-01",
			want:       "https://eastus2.authorization.azure.net/providers/Microsoft.Authorization/checkaccess?api-version=2099-01-01",
		},
		{
			name:     "fully formed url with checkaccess path is returned unchanged",
			endpoint: "https://eastus2.authorization.azure.net/providers/microsoft.authorization/checkAccess?api-version=2021-06-01-preview",
			want:     "https://eastus2.authorization.azure.net/providers/microsoft.authorization/checkAccess?api-version=2021-06-01-preview",
		},
		{
			name:     "empty endpoint returns error",
			endpoint: "",
			wantErr:  true,
		},
		{
			name:     "non-https endpoint returns error",
			endpoint: "http://westcentralus.authorization.azure.net",
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := buildCheckAccessV2URL(tt.endpoint, tt.apiVersion)
			if tt.wantErr {
				assert.Errorf(t, err, "expect error, but got none. Got: %q", got)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tt.want, got)
			}
		})
	}
}

// Test_ConvertCheckAccessResponse_DenyAssignmentIsSystemProtected is a
// regression test for a bug where guard returned HTTP 500 ("an error on the
// server (\"unknown\")") instead of a decision whenever the Azure PDP response
// contained a denyAssignment. The PDP emits denyAssignment.isSystemProtected as
// a JSON boolean, but AzureDenyAssignment.IsSystemProtected was typed string,
// so json.Unmarshal failed with:
//
//	json: cannot unmarshal bool into Go struct field
//	  .0.denyAssignment.isSystemProtected of type string
//
// which ConvertCheckAccessResponse surfaced as a 500. This test feeds a
// representative deny response (isSystemProtected: true) and asserts it
// unmarshals cleanly and yields a proper deny verdict.
func Test_ConvertCheckAccessResponse_DenyAssignmentIsSystemProtected(t *testing.T) {
	body := []byte(`[
		{
			"accessDecision": "NotAllowed",
			"actionId": "Microsoft.ContainerService/managedClusters/apps/deployments/write",
			"isDataAction": true,
			"roleAssignment": null,
			"denyAssignment": {
				"metadata": null,
				"isSystemProtected": true,
				"isBuiltIn": false,
				"id": "/subscriptions/sub/resourceGroups/AIM_rg/providers/Microsoft.Authorization/denyAssignments/c8964e52",
				"name": "c8964e52",
				"description": "Deny assignment for AIManager managed resource group.",
				"scope": "/subscriptions/sub/resourceGroups/AIM_rg",
				"doNotApplyToChildScopes": false
			},
			"timeToLiveInMs": 300000
		}
	]`)

	status, err := ConvertCheckAccessResponse(context.Background(), "minsha@microsoft.com", body)
	assert.NoError(t, err, "boolean isSystemProtected must not cause an unmarshal error / 500")
	assert.NotNil(t, status)
	assert.False(t, status.Allowed, "a NotAllowed decision must be denied")
	assert.True(t, status.Denied)
	assert.Equal(t, AccessNotAllowedVerdict, status.Reason)
}
