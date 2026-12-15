// Decode the shared five-field subset in a fixed offset, independent of host TZ.
package main

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/robfig/cron/v3"
)

func number(s string) int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		panic(err)
	}
	return n
}

func main() {
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), "\t")
		if len(fields) != 3 {
			panic("bad schedule row")
		}
		schedule, err := cron.ParseStandard(fields[0])
		if err != nil {
			fmt.Println("ERR")
			continue
		}
		zone := time.FixedZone("", int(number(fields[1])))
		next := schedule.Next(time.Unix(number(fields[2]), 0).In(zone))
		if next.IsZero() {
			fmt.Println("NONE")
		} else {
			fmt.Printf("OK\t%d\n", next.Unix())
		}
	}
	if err := scanner.Err(); err != nil {
		panic(err)
	}
}
