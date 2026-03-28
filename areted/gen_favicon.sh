#!/bin/sh
# Generate a mountain/arete favicon for areted
# Requires ImageMagick

convert -size 64x64 xc:none \
  -fill '#1a1a2e' -draw 'rectangle 0,0 64,64' \
  -fill '#e0e0e0' -draw 'polygon 32,8 52,48 12,48' \
  -fill '#c0c0c0' -draw 'polygon 32,8 42,48 32,30' \
  -fill '#1a1a2e' -draw 'polygon 20,48 32,28 44,48' \
  -fill '#e0e0e0' -draw 'polygon 32,28 36,36 28,36' \
  -fill '#007a50' -draw 'rectangle 0,48 64,64' \
  static/favicon.png

echo "Generated static/favicon.png"
