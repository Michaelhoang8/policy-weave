package weave

import rego.v1

as_list(value) := value if is_array(value)
as_list(value) := [value] if is_string(value)
as_list(value) := [] if {
    not is_array(value)
    not is_string(value)
}

enabled(rule) if input.controls[rule]

finding(rule, resource, statement, field, message) := {
    "rule": rule,
    "resource": resource.address,
    "statement": statement,
    "field": field,
    "message": message,
    "severity": "blocking",
}

principal_wildcard(statement) if statement.Principal == "*"
principal_wildcard(statement) if {
    is_object(statement.Principal)
    some values in statement.Principal
    "*" in as_list(values)
}

github_statement(statement) if {
    "sts:AssumeRoleWithWebIdentity" in as_list(statement.Action)
    is_object(statement.Principal)
    some principal in as_list(object.get(statement.Principal, "Federated", []))
    endswith(principal, ":oidc-provider/token.actions.githubusercontent.com")
}

exact_audience(statement) if {
    condition := object.get(statement, "Condition", {})
    equals := object.get(condition, "StringEquals", {})
    values := as_list(object.get(equals, "token.actions.githubusercontent.com:aud", []))
    count(values) > 0
    every value in values { value == input.scope.audience }
}

scoped_subject(statement) if {
    condition := object.get(statement, "Condition", {})
    equals := object.get(condition, "StringEquals", {})
    values := as_list(object.get(equals, "token.actions.githubusercontent.com:sub", []))
    count(values) > 0
    every value in values { value in input.scope.subjects }
}

findings contains finding("PW-IAM-001", resource, number, "Principal", "Allow trust statement includes a wildcard principal.") if {
    enabled("PW-IAM-001")
    some resource in input.resources
    some number, statement in resource.trust
    statement.Effect == "Allow"
    principal_wildcard(statement)
}

findings contains finding("PW-OIDC-001", resource, number, "Condition", "GitHub OIDC audience is not constrained to the configured exact audience.") if {
    enabled("PW-OIDC-001")
    some resource in input.resources
    some number, statement in resource.trust
    statement.Effect == "Allow"
    github_statement(statement)
    not exact_audience(statement)
}

findings contains finding("PW-OIDC-002", resource, number, "Condition", "GitHub OIDC subject is not constrained to configured exact subject claims.") if {
    enabled("PW-OIDC-002")
    some resource in input.resources
    some number, statement in resource.trust
    statement.Effect == "Allow"
    github_statement(statement)
    not scoped_subject(statement)
}

wildcard_permission(statement) if {
    some action in as_list(statement.Action)
    contains(action, "*")
}
wildcard_permission(statement) if {
    some action in as_list(statement.Action)
    contains(action, "?")
}
wildcard_permission(statement) if "*" in as_list(statement.Resource)

findings contains finding("PW-IAM-002", resource, number, "Action/Resource", "Allow permission uses a wildcard action or all resources under the local guardrail.") if {
    enabled("PW-IAM-002")
    some resource in input.resources
    some number, statement in resource.permissions
    statement.Effect == "Allow"
    wildcard_permission(statement)
}

findings contains finding("PW-CRED-001", resource, -1, "user", "The candidate plan retains or creates a long-lived IAM access key.") if {
    enabled("PW-CRED-001")
    some resource in input.resources
    resource.type == "aws_iam_access_key"
}

world_open(resource) if resource.network.cidr_ipv4 == "0.0.0.0/0"
world_open(resource) if resource.network.cidr_ipv6 == "::/0"
admin_exposed(resource) if resource.network.ip_protocol == "-1"
admin_exposed(resource) if {
    resource.network.ip_protocol in {"tcp", "6"}
    some port in input.scope.admin_ports
    resource.network.from_port <= port
    port <= resource.network.to_port
}

findings contains finding("PW-NET-001", resource, -1, "cidr/from_port/to_port", "A world-open ingress range includes a configured administrative TCP port.") if {
    enabled("PW-NET-001")
    some resource in input.resources
    resource.type == "aws_vpc_security_group_ingress_rule"
    world_open(resource)
    admin_exposed(resource)
}

result := {"findings": sort([item | item := findings[_]])}
