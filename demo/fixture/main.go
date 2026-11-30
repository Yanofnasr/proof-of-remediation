// The demo service reads its installed template package at startup.
package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
)

func main() {
	template, err := os.ReadFile("/app/node_modules/receipt-template/receipt.txt")
	if err != nil {
		log.Fatal(err)
	}
	http.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, string(template))
	})
	log.Fatal(http.ListenAndServe(":8080", nil))
}
