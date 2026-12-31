DIST = target/pktbite-gui-linux-$(shell uname -m).tar.gz
DESIGNS = $(addprefix pktbite-,dashboard.png concept.png globe.png wiremap.png flows.png heatmap.png inspector.png)

.PHONY: dist
dist:
	cargo build --release --locked --target-dir ./target
	tar -czf $(DIST) --transform='s,^,pktbite-gui/,' \
		README.md PLAN.md pktbite-gui.desktop assets/NATURAL-EARTH-LICENSE.txt $(DESIGNS) \
		-C target/release pktbite-gui
