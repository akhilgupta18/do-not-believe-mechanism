mock_provider "helm" {}
variables {
  public_url  = "https://access.example.com"
  apps_domain = "apps.example.com"
}
run "sensible_defaults" {
  command = plan
  assert {
    condition     = yamldecode(helm_release.this.values[0]).replicas == 2 && yamldecode(helm_release.this.values[0]).existingSecret == "dnb-control-plane"
    error_message = "two replicas and the usual Secret"
  }
  assert {
    condition     = fileexists("${helm_release.this.chart}/Chart.yaml")
    error_message = "the chart is not where the module looks"
  }
}
run "the_databases_authority" {
  command = plan
  variables {
    extra_ca_certs = "rds-ca"
  }
  assert {
    condition     = yamldecode(helm_release.this.values[0]).extraCaCerts == "rds-ca"
    error_message = "the API would refuse the database's certificate"
  }
}
run "own_values_win" {
  command = plan
  variables {
    extra_values = ["replicas: 3"]
  }
  assert {
    condition     = helm_release.this.values[1] == "replicas: 3"
    error_message = "extra values come last"
  }
}
run "console_inside_the_apps_domain_is_refused" {
  command = plan
  variables {
    public_url = "https://access.apps.example.com"
  }
  expect_failures = [var.apps_domain]
}
run "plain_http_is_refused" {
  command = plan
  variables {
    public_url = "http://access.example.com"
  }
  expect_failures = [var.public_url]
}
