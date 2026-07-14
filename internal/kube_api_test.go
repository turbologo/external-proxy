package internal

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func annotatedIngress(namespace, name, domain, snippet string, tlsSecretName string) *networkingv1.Ingress {
	ing := &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace,
			Name:      name,
			Annotations: map[string]string{
				"external-proxy/domain":          domain,
				"external-proxy/server-snippets": snippet,
			},
		},
		Spec: networkingv1.IngressSpec{
			Rules: []networkingv1.IngressRule{{Host: domain}},
		},
	}
	if tlsSecretName != "" {
		ing.Spec.TLS = []networkingv1.IngressTLS{{Hosts: []string{domain}, SecretName: tlsSecretName}}
	}
	return ing
}

func plainIngress(namespace, name, host, tlsSecretName string) *networkingv1.Ingress {
	ing := &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec: networkingv1.IngressSpec{
			Rules: []networkingv1.IngressRule{{Host: host}},
		},
	}
	if tlsSecretName != "" {
		ing.Spec.TLS = []networkingv1.IngressTLS{{Hosts: []string{host}, SecretName: tlsSecretName}}
	}
	return ing
}

func tlsSecret(namespace, name string, annotations map[string]string, crt, key string) *corev1.Secret {
	data := map[string][]byte{}
	if crt != "" {
		data["tls.crt"] = []byte(crt)
	}
	if key != "" {
		data["tls.key"] = []byte(key)
	}
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, Annotations: annotations},
		Type:       corev1.SecretTypeTLS,
		Data:       data,
	}
}

func readServers(t *testing.T, api *KubeApi) map[string]Server {
	t.Helper()
	servers, err := api.ReadServers()
	if err != nil {
		t.Fatalf("ReadServers: %v", err)
	}
	byDomain := map[string]Server{}
	for _, s := range servers {
		byDomain[s.Domain] = s
	}
	return byDomain
}

// A site with its annotated cert secret in the same namespace (the common
// website-builder case).
func TestReadServersAnnotatedSecretSameNamespace(t *testing.T) {
	clientset := fake.NewClientset(
		annotatedIngress("website-builder", "site-external", "site.com", "server {}", "site-secret"),
		tlsSecret("website-builder", "site-secret", map[string]string{"external-proxy/domain": "site.com"}, "CRT", "KEY"),
	)
	api := &KubeApi{clientset: clientset, namespaces: []string{"website-builder"}}

	servers := readServers(t, api)
	if len(servers) != 1 {
		t.Fatalf("want 1 server, got %v", servers)
	}
	if s := servers["site.com"]; s.Cert.Certificate != "CRT" || s.Cert.PrivateKey != "KEY" {
		t.Errorf("wrong cert: %+v", s.Cert)
	}
}

// An annotated cert secret may live in another watched namespace.
func TestReadServersAnnotatedSecretOtherNamespace(t *testing.T) {
	clientset := fake.NewClientset(
		annotatedIngress("website-builder", "site-external", "site.com", "server {}", ""),
		tlsSecret("turbologo", "site-secret", map[string]string{"external-proxy/domain": "site.com"}, "CRT", "KEY"),
	)
	api := &KubeApi{clientset: clientset, namespaces: []string{"website-builder", "turbologo"}}

	servers := readServers(t, api)
	if s := servers["site.com"]; s.Cert.Certificate != "CRT" {
		t.Errorf("wrong cert: %+v", s.Cert)
	}
}

// The annotated object is a mergeable-ingress minion: no TLS of its own, the
// matching master in another namespace references the cert by secretName.
func TestReadServersCertViaMatchingIngressSecretName(t *testing.T) {
	clientset := fake.NewClientset(
		annotatedIngress("website-builder", "app.com-wb-minion", "app.com", "server {}", ""),
		plainIngress("turbologo", "app.com", "app.com", "app-master-cert"),
		// no external-proxy/domain annotation on the secret
		tlsSecret("turbologo", "app-master-cert", nil, "MASTERCRT", "MASTERKEY"),
	)
	api := &KubeApi{clientset: clientset, namespaces: []string{"website-builder", "turbologo"}}

	servers := readServers(t, api)
	if s := servers["app.com"]; s.Cert.Certificate != "MASTERCRT" {
		t.Errorf("wrong cert: %+v", s.Cert)
	}
}

// No cert anywhere -> the default cert secret (outside the watched
// namespaces) is served.
func TestReadServersDefaultCertFallback(t *testing.T) {
	clientset := fake.NewClientset(
		annotatedIngress("website-builder", "bare-external", "bare.com", "server {}", ""),
		// master exists but references no secret (spec.tls without secretName)
		plainIngress("turbologo", "bare.com", "bare.com", ""),
		tlsSecret("nginx-ingress", "default-server-cert", nil, "DEFCRT", "DEFKEY"),
	)
	api := &KubeApi{
		clientset:         clientset,
		namespaces:        []string{"website-builder", "turbologo"},
		defaultCertSecret: "nginx-ingress/default-server-cert",
	}

	servers := readServers(t, api)
	if s := servers["bare.com"]; s.Cert.Certificate != "DEFCRT" || s.Cert.PrivateKey != "DEFKEY" {
		t.Errorf("wrong cert: %+v", s.Cert)
	}
}

// No cert and no default configured -> the domain is skipped, never written
// with an empty certificate.
func TestReadServersSkippedWithoutCertAndDefault(t *testing.T) {
	clientset := fake.NewClientset(
		annotatedIngress("website-builder", "bare-external", "bare.com", "server {}", ""),
		annotatedIngress("website-builder", "ok-external", "ok.com", "server {}", ""),
		tlsSecret("website-builder", "ok-secret", map[string]string{"external-proxy/domain": "ok.com"}, "CRT", "KEY"),
	)
	api := &KubeApi{clientset: clientset, namespaces: []string{"website-builder"}}

	servers := readServers(t, api)
	if _, ok := servers["bare.com"]; ok {
		t.Errorf("bare.com should be skipped, got %+v", servers["bare.com"])
	}
	if _, ok := servers["ok.com"]; !ok {
		t.Errorf("ok.com missing: %v", servers)
	}
}

// Ingresses without the external-proxy annotations (e.g. the ~700 minions
// mirrored into the second namespace) produce no servers.
func TestReadServersIgnoresUnannotated(t *testing.T) {
	clientset := fake.NewClientset(
		plainIngress("turbologo", "site.com", "site.com", ""),
	)
	api := &KubeApi{clientset: clientset, namespaces: []string{"turbologo"}}

	servers := readServers(t, api)
	if len(servers) != 0 {
		t.Errorf("want no servers, got %v", servers)
	}
}

// Wildcard hosts are matched verbatim between minion and master.
func TestReadServersWildcardDomain(t *testing.T) {
	clientset := fake.NewClientset(
		annotatedIngress("website-builder", "sites-minion", "*.app.site", "server {}", ""),
		plainIngress("turbologo", "sites-master", "*.app.site", "wild-cert"),
		tlsSecret("turbologo", "wild-cert", nil, "WILDCRT", "WILDKEY"),
	)
	api := &KubeApi{clientset: clientset, namespaces: []string{"website-builder", "turbologo"}}

	servers := readServers(t, api)
	if s := servers["*.app.site"]; s.Cert.Certificate != "WILDCRT" {
		t.Errorf("wrong cert: %+v", s.Cert)
	}
}
