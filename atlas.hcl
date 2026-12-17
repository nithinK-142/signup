data "external_schema" "gorm" {
  program = [
    "go", "tool", "atlas-provider-gorm", "load",
    "--path", "./internal/models",
    "--dialect", "postgres",
  ]
}

env "gorm" {
  src = data.external_schema.gorm.url
  dev = "docker://postgres/17/dev?search_path=public"
  url = getenv("DATABASE_URL")

  migration {
    dir              = "file://migrations"
    revisions_schema = "public"
  }
}
