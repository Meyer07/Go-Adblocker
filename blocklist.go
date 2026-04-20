package main

import (
    "bufio"
    "log"
    "net"
    "net/http"
    "net/url"
    "os"
    "strings"
    "io"
)

// --- Blocklist ---

type Blocklist struct {
    domains map[string]bool
}

func LoadBlocklist(path string) *Blocklist {
    bl := &Blocklist{domains: make(map[string]bool)}

    f, err := os.Open(path)
    if err != nil {
        log.Printf("Warning: could not open blocklist: %v", err)
        return bl
    }
    defer f.Close()

    scanner := bufio.NewScanner(f)
    for scanner.Scan() {
        line := strings.TrimSpace(scanner.Text())

        // Skip comments and empty lines
        if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
            continue
        }

        // Handle hosts-file format: "0.0.0.0 example.com"
        fields := strings.Fields(line)
        if len(fields) == 2 {
            bl.domains[fields[1]] = true
            continue
        }

        // Plain domain
        bl.domains[line] = true
    }

    log.Printf("Loaded %d blocked domains", len(bl.domains))
    return bl
}

func (bl *Blocklist) IsBlocked(host string) bool {
    // Strip port if present
    h, _, err := net.SplitHostPort(host)
    if err != nil {
        h = host
    }

    // Check exact match and parent domains
    // e.g. "ads.example.com" matches block on "example.com"
    parts := strings.Split(h, ".")
    for i := range parts {
        candidate := strings.Join(parts[i:], ".")
        if bl.domains[candidate] {
            return true
        }
    }
    return false
}

// --- Proxy Handler ---

type ProxyHandler struct {
    blocklist *Blocklist
}

func (p *ProxyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
    host := r.Host

    if p.blocklist.IsBlocked(host) {
        log.Printf("[BLOCKED] %s %s", r.Method, host)
        http.Error(w, "Blocked by adblock proxy", http.StatusForbidden)
        return
    }

    if r.Method == http.MethodConnect {
        p.handleHTTPS(w, r)
    } else {
        p.handleHTTP(w, r)
    }
}

// Handle plain HTTP requests
func (p *ProxyHandler) handleHTTP(w http.ResponseWriter, r *http.Request) {
    log.Printf("[HTTP] %s %s", r.Method, r.URL)

    // Make sure the URL is absolute
    if !r.URL.IsAbs() {
        http.Error(w, "Non-absolute URL", http.StatusBadRequest)
        return
    }

    // Remove proxy headers
    r.Header.Del("Proxy-Connection")
    r.RequestURI = ""

    client := &http.Client{}
    resp, err := client.Do(r)
    if err != nil {
        http.Error(w, "Error forwarding request: "+err.Error(), http.StatusBadGateway)
        return
    }
    defer resp.Body.Close()

    // Copy response headers
    for key, values := range resp.Header {
        for _, v := range values {
            w.Header().Add(key, v)
        }
    }
    w.WriteHeader(resp.StatusCode)
    io.Copy(w, resp.Body)
}

// Handle HTTPS via CONNECT tunneling
func (p *ProxyHandler) handleHTTPS(w http.ResponseWriter, r *http.Request) {
    log.Printf("[HTTPS TUNNEL] %s", r.Host)

    // Resolve the target
    targetURL, err := url.Parse("https://" + r.Host)
    if err != nil || targetURL.Host == "" {
        http.Error(w, "Invalid host", http.StatusBadRequest)
        return
    }

    // Connect to destination
    destConn, err := net.Dial("tcp", r.Host)
    if err != nil {
        http.Error(w, "Could not connect to destination", http.StatusBadGateway)
        return
    }
    defer destConn.Close()

    // Tell client the tunnel is established
    w.WriteHeader(http.StatusOK)

    // Hijack the connection
    hijacker, ok := w.(http.Hijacker)
    if !ok {
        http.Error(w, "Hijacking not supported", http.StatusInternalServerError)
        return
    }

    clientConn, _, err := hijacker.Hijack()
    if err != nil {
        return
    }
    defer clientConn.Close()

    // Bidirectional copy
    go io.Copy(destConn, clientConn)
    io.Copy(clientConn, destConn)
}