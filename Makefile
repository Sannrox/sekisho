.PHONY: all test test-integration update validate clippy
all:
	cargo build --all-targets --locked
test:
	cargo test --locked
test-integration:
	cargo test --locked --tests
update:
	@for s in $$(ls scripts/update-*.sh 2>/dev/null | sort); do bash $$s; done
validate: clippy
	cargo fmt --check
	bash scripts/check-workflows.sh
	python3 -m unittest discover -s scripts/tests -t .

# Package-wide lints would also restrict tests, benches and binaries.
LIB_LINTS := -D clippy::unwrap_used -D clippy::expect_used -D clippy::panic -D unsafe_code
clippy:
	cargo clippy --lib --locked -- -D warnings $(LIB_LINTS)
	cargo clippy --lib --locked --features postgres -- -D warnings $(LIB_LINTS)
	cargo clippy --all-targets --locked -- -D warnings
	cargo clippy --all-targets --locked --features postgres -- -D warnings
