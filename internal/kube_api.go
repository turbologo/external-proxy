package internal

import (
	"context"
	"fmt"
	"log"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

type ServerSettingsStorage interface {
	ReadServers() ([]Server, error)
}

type KubeApi struct {
	clientset  kubernetes.Interface
	namespaces []string
	// defaultCertSecret ("namespace/name") is the TLS secret served for
	// domains whose certificate cannot be resolved — typically the
	// nginx-ingress default server certificate. Empty disables the fallback:
	// such domains are skipped instead.
	defaultCertSecret string
}

type nsObjects struct {
	namespace string
	ingresses []networkingv1.Ingress
	secrets   []corev1.Secret
}

func NewKubeApi(namespaces []string, defaultCertSecret string) *KubeApi {
	// Default loading rules: $KUBECONFIG if set, else $HOME/.kube/config.
	loadingRules := clientcmd.NewDefaultClientConfigLoadingRules()
	config, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(loadingRules, &clientcmd.ConfigOverrides{}).ClientConfig()
	if err != nil {
		panic(err)
	}
	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		panic(err)
	}
	return &KubeApi{clientset: clientset, namespaces: namespaces, defaultCertSecret: defaultCertSecret}
}

func (api *KubeApi) ReadServers() ([]Server, error) {
	var all []nsObjects
	for _, ns := range api.namespaces {
		ingresses, err := api.clientset.NetworkingV1().Ingresses(ns).List(context.TODO(), metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		secrets, err := api.clientset.CoreV1().Secrets(ns).List(context.TODO(), metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		all = append(all, nsObjects{namespace: ns, ingresses: ingresses.Items, secrets: secrets.Items})
	}

	var defaultCert *Cert
	var servers []Server
	seen := make(map[string]bool)
	for _, src := range all {
		for _, ingress := range src.ingresses {
			annotations := ingress.Annotations
			domain, hasDomain := annotations["external-proxy/domain"]
			serverSnippets, hasServerSnippets := annotations["external-proxy/server-snippets"]
			if !hasDomain || !hasServerSnippets {
				continue
			}
			if seen[domain] {
				log.Printf("Duplicate external-proxy/domain %s (ingress %s/%s), skipping", domain, ingress.Namespace, ingress.Name)
				continue
			}

			cert := resolveCert(all, domain)
			if cert == nil {
				if api.defaultCertSecret == "" {
					log.Printf("No certificate for domain %s and no default cert secret configured, skipping", domain)
					continue
				}
				if defaultCert == nil {
					c, err := api.fetchSecretRef(api.defaultCertSecret)
					if err != nil {
						return nil, fmt.Errorf("fetch default cert secret %s: %w", api.defaultCertSecret, err)
					}
					defaultCert = c
				}
				cert = defaultCert
			}

			seen[domain] = true
			servers = append(servers, Server{
				Domain:  domain,
				Snippet: serverSnippets,
				Cert:    *cert,
			})
		}
	}

	return servers, nil
}

// resolveCert finds the TLS certificate for a domain:
//  1. a kubernetes.io/tls secret annotated external-proxy/domain=<domain>,
//     in any watched namespace;
//  2. the spec.tls secretName of any watched ingress serving the domain —
//     covers mergeable-ingress setups where the object carrying the
//     external-proxy annotations is a minion and the certificate reference
//     lives on the matching master in another namespace. The secret is read
//     from that ingress's own namespace.
func resolveCert(all []nsObjects, domain string) *Cert {
	for _, src := range all {
		for _, secret := range src.secrets {
			if secret.Type != corev1.SecretTypeTLS {
				continue
			}
			if secret.Annotations["external-proxy/domain"] != domain {
				continue
			}
			if cert := certFromSecret(&secret); cert != nil {
				return cert
			}
			log.Printf("Secret %s/%s matches domain %s but misses tls.crt or tls.key", src.namespace, secret.Name, domain)
		}
	}

	for _, src := range all {
		for _, ingress := range src.ingresses {
			if !ingressServesDomain(&ingress, domain) {
				continue
			}
			for _, tls := range ingress.Spec.TLS {
				if tls.SecretName == "" {
					continue
				}
				for i := range src.secrets {
					if src.secrets[i].Name != tls.SecretName {
						continue
					}
					if cert := certFromSecret(&src.secrets[i]); cert != nil {
						return cert
					}
					log.Printf("Secret %s/%s referenced by ingress %s/%s misses tls.crt or tls.key",
						src.namespace, tls.SecretName, src.namespace, ingress.Name)
				}
			}
		}
	}

	return nil
}

func ingressServesDomain(ingress *networkingv1.Ingress, domain string) bool {
	for _, rule := range ingress.Spec.Rules {
		if rule.Host == domain {
			return true
		}
	}
	for _, tls := range ingress.Spec.TLS {
		for _, host := range tls.Hosts {
			if host == domain {
				return true
			}
		}
	}
	return false
}

func certFromSecret(secret *corev1.Secret) *Cert {
	crt, crtOk := secret.Data["tls.crt"]
	key, keyOk := secret.Data["tls.key"]
	if !crtOk || !keyOk {
		return nil
	}
	return &Cert{Certificate: string(crt), PrivateKey: string(key)}
}

// fetchSecretRef reads a TLS secret referenced as "namespace/name" (it may
// live outside the watched namespaces, e.g. nginx-ingress/default-server-cert).
func (api *KubeApi) fetchSecretRef(ref string) (*Cert, error) {
	parts := strings.SplitN(ref, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil, fmt.Errorf("invalid secret reference %q, want namespace/name", ref)
	}
	secret, err := api.clientset.CoreV1().Secrets(parts[0]).Get(context.TODO(), parts[1], metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	cert := certFromSecret(secret)
	if cert == nil {
		return nil, fmt.Errorf("secret %s misses tls.crt or tls.key", ref)
	}
	return cert, nil
}
