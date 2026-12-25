package main

import "strings"

// mark is the Heawood logo: a plate (#) with a square on its corner (o), drawn
// larger than in the real one so that its shape shows. A character on the screen
// covers two columns and two rows of it, so a dot is twice as tall as it is wide.
// The square has an odd number of rows, so that it comes to a point at each side.
var mark = []string{
	"              ",
	" ############ ",
	"######oo######",
	"####oooooo####",
	"##oooooooooo##",
	"####oooooo####",
	"######oo######",
	" ############ ",
}

// quadrants are the block characters by which quarters they fill: 1 for the top
// left, 2 top right, 4 bottom left and 8 bottom right.
var quadrants = []rune(" ▘▝▀▖▌▞▛▗▚▐▜▄▙▟█")

// markLines draws the logo. The plate has the terminal's own text colour, so it
// stands out on a dark or a light background. The diamond is a background in
// the given text style; without one it is a hole.
func markLines(diamond string) []line {
	background := ""
	if strings.HasPrefix(diamond, "3") {
		background = "4" + diamond[1:] // 31 to 41, or 38;… to 48;…
	}
	var out []line
	for y := 0; y < len(mark); y += 2 {
		var l line
		for x := 0; x < len(mark[y]); x += 2 {
			filled, style := 0, ""
			for i, dot := range mark[y][x:x+2] + mark[y+1][x:x+2] {
				switch dot {
				case '#':
					filled |= 1 << i
				case 'o':
					style = background
				}
			}
			l = append(l, span{string(quadrants[filled]), style})
		}
		out = append(out, l)
	}
	return out
}
