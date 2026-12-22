# Records docs/demo/demo.gif, the demo in the README.
#
#   go build -o sink-php ./cmd/sink-php
#   PATH="$PWD:$PATH" vhs docs/demo/demo.tape
#
# Run it from the root of the repository, with sink-php in the PATH. It works
# on a copy of docs/demo/shop, so the files of the repository do not change.

Output docs/demo/demo.gif

Require sink-php

Set Shell bash
Set Theme "GitHub Dark"
Set FontFamily "JetBrains Mono"
Set FontSize 18
Set Width 1240
Set Height 640
Set Padding 24
Set Framerate 15
Set TypingSpeed 40ms

Hide
Type `demo=$(mktemp -d) && cp -r docs/demo/shop "$demo" && cd "$demo" && PS1='$ ' && clear` Enter
Sleep 1s
Show

Type "cat shop/signup.php shop/members.php" Enter
Sleep 4s
Type "sink-php scan shop" Enter
Sleep 7s
Type "clear" Enter
Type `sed -i "s/\$row\['name'\]/htmlspecialchars(&)/" shop/members.php` Enter
Sleep 500ms
Type "grep echo shop/members.php" Enter
Sleep 2s
Type "sink-php scan shop" Enter
Sleep 4s

Hide
Type `cd / && rm -r "$demo"` Enter
