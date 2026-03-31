.PHONY: build

build:
	@if [ -f nexus_build_result.yaml ]; then \
		echo "nexus_build_result.yaml already exists, skipping build."; \
		exit 0; \
	fi; \
	echo "Building monero-oxide workspace..."; \
	cargo build 2>&1 && \
	echo "language: rust" > nexus_build_result.yaml && \
	echo "build_targets:" >> nexus_build_result.yaml && \
	echo "  - ." >> nexus_build_result.yaml && \
	echo 'installation_script: "cargo build"' >> nexus_build_result.yaml && \
	echo 'run_test_command: "cargo test --workspace --exclude monero-oxide-verify-chain --exclude monero-wallet --exclude monero-simple-request-rpc"' >> nexus_build_result.yaml && \
	echo 'developer_note: ""' >> nexus_build_result.yaml && \
	echo 'blocking_error: ""' >> nexus_build_result.yaml && \
	echo "nexus_build_result.yaml created successfully."
