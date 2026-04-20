package main

import (
    "log"
    "net/http"
)

const PORT = ":8080"

func main() {
    bl := LoadBlocklist("blocklist/easylist.txt")

    proxy := &ProxyHandler{blocklist: bl}

    log.Printf("Starting proxy on %s\n", PORT)
    log.Fatal(http.ListenAndServe(PORT, proxy))
}