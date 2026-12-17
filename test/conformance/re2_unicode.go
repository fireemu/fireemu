// Evaluate the requested boundary points independently with Go regexp.
package main

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

func main() {
	if unicode.Version != "17.0.0" {
		panic("regenerate Unicode deltas for Go " + unicode.Version)
	}
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(nil, 1<<20)
	for in.Scan() {
		fields := strings.Fields(in.Text())
		pattern := fields[0]
		re := regexp.MustCompile(pattern)
		var result strings.Builder
		for _, field := range fields[1:] {
			cp, err := strconv.ParseInt(field, 16, 32)
			if err != nil {
				panic(err)
			}
			if re.MatchString(string(rune(cp))) {
				result.WriteByte('1')
			} else {
				result.WriteByte('0')
			}
		}
		fmt.Println(result.String())
	}
	if err := in.Err(); err != nil {
		panic(err)
	}
}
