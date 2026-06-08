-include ../.env

.PHONY: install build test fmt clean snapshot deploy-sepolia

install:
	forge install foundry-rs/forge-std --no-commit

build:
	forge build

test:
	forge test -vvv

fmt:
	forge fmt

snapshot:
	forge snapshot

clean:
	forge clean

deploy-sepolia:
	forge script script/Deploy.s.sol:DeployZKVote \
		--rpc-url sepolia --broadcast --verify -vvvv
