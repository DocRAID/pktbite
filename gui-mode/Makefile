DIST = target/pktbite-gui-linux-$(shell uname -m).tar.gz

.PHONY: dist
dist:
	cargo build --release --locked --target-dir ./target
	tar -czf $(DIST) --transform='s,^,pktbite-gui/,' \
		README.md pktbite-gui.desktop assets/NATURAL-EARTH-LICENSE.txt \
		-C target/release pktbite-gui
