.PHONY: build test
build:
	python3 build.py
	python3 Tests/package.py

test:
	mkdir -p build
	swiftc -module-cache-path build/cache Sources/Accounts.swift Sources/Workflow.swift Sources/Scanner.swift Sources/Session.swift Tests/main.swift -o build/tests
	./build/tests
