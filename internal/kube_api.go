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

// candidate is an annotated ingress claiming a domain, together with the
// objects of its namespace.
type candidate struct {
	src     *nsObjects
	ingress *networkingv1.Ingress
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

	// Group annotated ingresses by domain; a domain may be claimed by several
	// ingresses (e.g. a re-provisioned site leaving an orphaned twin behind).
	var domains []string
	byDomain := make(map[string][]candidate)
	for si := range all {
		src := &all[si]
		for ii := range src.ingresses {
			ingress := &src.ingresses[ii]
			domain, hasDomain := ingress.Annotations["external-proxy/domain"]
			_, hasServerSnippets := ingress.Annotations["external-proxy/server-snippets"]
			if !hasDomain || !hasServerSnippets {
				continue
			}
			if _, ok := byDomain[domain]; !ok {
				domains = append(domains, domain)
			}
			byDomain[domain] = append(byDomain[domain], candidate{src: src, ingress: ingress})
		}
	}

	var defaultCert *Cert
	var servers []Server
	for _, domain := range domains {
		cands := byDomain[domain]
		winner := pickIngress(cands)
		if len(cands) > 1 {
			log.Printf("Domain %s is claimed by %d ingresses, using %s/%s",
				domain, len(cands), winner.ingress.Namespace, winner.ingress.Name)
		}

		// The winner's own spec.tls secret takes precedence, so the served
		// certificate always belongs to the object that won the domain.
		cert := ownCert(winner)
		if cert == nil {
			cert = resolveCert(all, domain)
		}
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

		servers = append(servers, Server{
			Domain:  domain,
			Snippet: winner.ingress.Annotations["external-proxy/server-snippets"],
			Cert:    *cert,
		})
	}

	return servers, nil
}

// pickIngress chooses which of the ingresses claiming a domain to serve.
// Masters with an issued certificate win: an ingress whose own spec.tls
// secret exists outranks one without (its twin is an orphan or is still
// being provisioned), a non-minion outranks a minion. Within the same rank
// the newest object wins — after a site re-provision the fresh ingress is
// the live one.
func pickIngress(cands []candidate) candidate {
	best := cands[0]
	bestRank := candidateRank(best)
	for _, c := range cands[1:] {
		rank := candidateRank(c)
		if rank > bestRank ||
			(rank == bestRank && c.ingress.CreationTimestamp.After(best.ingress.CreationTimestamp.Time)) {
			best, bestRank = c, rank
		}
	}
	return best
}

func candidateRank(c candidate) int {
	if ownCert(c) != nil {
		return 2
	}
	if c.ingress.Annotations["nginx.org/mergeable-ingress-type"] != "minion" {
		return 1
	}
	return 0
}

// ownCert returns the certificate referenced by the ingress's own spec.tls
// secretName, if that secret exists in its namespace.
func ownCert(c candidate) *Cert {
	for _, tls := range c.ingress.Spec.TLS {
		if tls.SecretName == "" {
			continue
		}
		for i := range c.src.secrets {
			if c.src.secrets[i].Name != tls.SecretName {
				continue
			}
			if cert := certFromSecret(&c.src.secrets[i]); cert != nil {
				return cert
			}
		}
	}
	return nil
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
