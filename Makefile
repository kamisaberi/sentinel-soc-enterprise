.PHONY: models configure build test clean

VENV_PY := /home/kami/sentinel-soc-enterprise/.venv/bin/python3
BUILD_DIR := /home/kami/sentinel-soc-enterprise/build

models:
	$(VENV_PY) /home/kami/sentinel-soc-enterprise/models/build_baseline_openvino_models.py

configure:
	cmake -S /home/kami/sentinel-soc-enterprise -B $(BUILD_DIR) -DCMAKE_BUILD_TYPE=Release

build: configure
	cmake --build $(BUILD_DIR) -j$$(nproc)

test: models build
	ctest --test-dir $(BUILD_DIR) --output-on-failure

clean:
	rm -rf $(BUILD_DIR)
