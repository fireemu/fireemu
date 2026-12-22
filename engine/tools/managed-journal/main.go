// Read every complete record with strict framing and CRC verification.
package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/syndtr/goleveldb/leveldb/journal"
)

func main() {
	r := journal.NewReader(os.Stdin, nil, true, true)
	for {
		rec, err := r.Next()
		if err == io.EOF {
			return
		}
		if err != nil {
			log.Fatal(err)
		}
		data, err := io.ReadAll(rec)
		if err != nil {
			log.Fatal(err)
		}
		if _, err := fmt.Println(base64.StdEncoding.EncodeToString(data)); err != nil {
			log.Fatal(err)
		}
	}
}
