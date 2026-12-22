// Print full matches of single-rune patterns in re2_driver C format.
package main

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"strings"
	"unicode"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--unicode-version" {
		fmt.Println(unicode.Version)
		return
	}
	if unicode.Version != "17.0.0" {
		panic("review the Unicode fold expectations")
	}
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		re := regexp.MustCompile("^(?:" + in.Text() + ")$")
		var spans []string
		lo, hi := -1, -1
		for cp := 0; cp <= unicode.MaxRune; cp++ {
			if cp >= 0xd800 && cp <= 0xdfff {
				continue
			}
			if re.MatchString(string(rune(cp))) {
				if lo < 0 {
					lo = cp
				}
				hi = cp
			} else if lo >= 0 {
				spans = append(spans, fmt.Sprintf("%x-%x", lo, hi))
				lo = -1
			}
		}
		if lo >= 0 {
			spans = append(spans, fmt.Sprintf("%x-%x", lo, hi))
		}
		fmt.Println(strings.Join(spans, " "))
	}
	if err := in.Err(); err != nil {
		panic(err)
	}
}
