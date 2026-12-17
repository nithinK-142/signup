.PHONY: run db-diff db-up tidy clean

ENV = set -a; . ./.env; set +a;
HASH = { [ ! -d migrations ] || atlas migrate hash --dir file://migrations; }

# Development
run:
	air -c .air.toml

# Database migrations
db-diff:
	@test -n "$(NAME)" || { echo "Usage: make db-diff NAME=initial"; exit 2; }
	@$(HASH) && $(ENV) atlas migrate diff "$(NAME)" --env gorm

db-up:
	@$(HASH) && $(ENV) atlas migrate apply --env gorm --allow-dirty

# Maintenance
tidy:
	go mod tidy

clean:
	rm -rf tmp vendor