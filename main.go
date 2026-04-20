package main

import (
	"log"
	"net/http"
)

const port =":8080"

func main()
{
	bl:=loadblocklist(blocklists/easylist.txt)

	proxy:=&ProxyHandler{blocklist:bl}

	log.printf("Starting proxy on %s\n", PORT)
	log.Fatal(http.ListenAndServe(PORT, proxy))
}