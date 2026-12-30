package main

import (
	"image"
	"image/color"
)

// iconColourPNG is the tray icon on Linux. A panel there can be dark or light and
// nothing recolours the icon for it, so it brings its own background, like the
// app's icon does.
func iconColourPNG() []byte {
	const r = 10 // the corners
	img := image.NewNRGBA(image.Rect(0, 0, iconSize, iconSize))
	for y := 0; y < iconSize; y++ {
		for x := 0; x < iconSize; x++ {
			dx, dy := max(r-x, x-(iconSize-1-r), 0), max(r-y, y-(iconSize-1-r), 0)
			switch d := dx*dx + dy*dy; {
			case d > r*r:
			case d > (r-1)*(r-1) || x == 0 || y == 0 || x == iconSize-1 || y == iconSize-1:
				img.SetNRGBA(x, y, color.NRGBA{R: 90, G: 90, B: 90, A: 255})
			default:
				img.SetNRGBA(x, y, color.NRGBA{A: 255})
			}
		}
	}
	drawMesh(img, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
	return encodeIcon(img)
}
