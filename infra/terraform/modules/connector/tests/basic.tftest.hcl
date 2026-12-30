mock_provider "helm" {}
variables {
  namespace         = "net-a"
  control_plane_url = "https://access.example.com"
  enrollment_token  = "example-token"
}
run "the_token_is_only_in_the_sensitive_part" {
  command = plan
  assert {
    condition     = !strcontains(helm_release.this.values[0], "example-token") && helm_release.this.set_sensitive[0].name == "enrollmentToken"
    error_message = "the token must not be among the ordinary values"
  }
  assert {
    condition     = yamldecode(helm_release.this.values[0]).networkPolicy.enabled
    error_message = "nothing may connect to a connector"
  }
}
run "the_own_list_reaches_the_chart" {
  command = plan
  variables {
    allowed_targets = ["10.20.0.0/16:443"]
  }
  assert {
    condition     = yamldecode(helm_release.this.values[0]).allowedTargets == ["10.20.0.0/16:443"]
    error_message = "the list must reach the connectors"
  }
}
run "plain_http_is_refused" {
  command = plan
  variables {
    control_plane_url = "http://access.example.com"
  }
  expect_failures = [var.control_plane_url]
}
