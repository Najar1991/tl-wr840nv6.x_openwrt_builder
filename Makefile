CT_IMG    := localhost/tl-wr840nv6.x_openwrt_builder
CT_NAME   := openwrt-builder
BUILD_DIR := /root/openwrt-19.07-tl-wr840n-v6.x
OUT_DIR   := $(CURDIR)/bin
JOBS      ?= $(shell nproc 2>/dev/null || echo 1)

v6.2: container openwrt clean

container: container_img run

container_img: Dockerfile .config
	docker build -t $(CT_IMG) .

run:
	mkdir -p $(OUT_DIR)
	docker run -dit \
		--name $(CT_NAME) \
		-h     $(CT_NAME)  \
		-w     $(BUILD_DIR) \
		-v     $(OUT_DIR):$(BUILD_DIR)/bin \
		$(CT_IMG)

prepare:
	docker exec $(CT_NAME) bash -ec ' \
		cd "$(BUILD_DIR)"; \
		if [ ! -d package/feeds/luci ] || [ ! -d package/feeds/packages ]; then \
			./scripts/feeds update -a; \
			./scripts/feeds install -a; \
		fi; \
		if [ ! -f .config ]; then \
			cp /root/config.project .config; \
			make defconfig; \
		fi'

config: prepare
	docker exec -it $(CT_NAME) make -C $(BUILD_DIR) menuconfig

openwrt: prepare
	docker exec $(CT_NAME) make -C $(BUILD_DIR) -j$(JOBS)

clean:
	docker rm -f $(CT_NAME) >/dev/null 2>&1 || true

realclean: clean
	docker rmi -f $(CT_IMG) >/dev/null 2>&1 || true

pristine: realclean
	rm -rf $(OUT_DIR)

.PHONY: v6.2 container container_img run prepare config openwrt clean realclean pristine

