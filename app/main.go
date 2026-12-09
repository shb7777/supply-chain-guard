package main

import (
	"fmt"
	"log"
	"net/http"
)

// version is injected at build time:
//   official build  -> "official"
//   attacker build  -> "HACKED"
var version = "official"

func main() {
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "Secure Supply Chain Demo | build: %s\n", version)
	})

	http.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, "ok")
	})

	log.Printf("server starting on :8080 (build=%s)", version)
	log.Fatal(http.ListenAndServe(":8080", nil))
}
