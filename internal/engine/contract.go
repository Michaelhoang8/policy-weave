package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

var Rules = []string{"PW-IAM-001", "PW-OIDC-001", "PW-OIDC-002", "PW-IAM-002", "PW-CRED-001", "PW-NET-001"}

func object(value any, required []string, optional ...string) (map[string]any, error) {
	result, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("object required")
	}
	allowed := map[string]bool{}
	for _, key := range required {
		allowed[key] = true
		if _, ok := result[key]; !ok {
			return nil, errors.New("required field missing")
		}
	}
	for _, key := range optional {
		allowed[key] = true
	}
	for key := range result {
		if !allowed[key] {
			return nil, errors.New("unsupported field")
		}
	}
	return result, nil
}

func text(value any) (string, error) {
	result, ok := value.(string)
	if !ok || len(result) == 0 || len(result) > 2048 {
		return "", errors.New("bounded nonempty string required")
	}
	for _, char := range result {
		if char < 32 {
			return "", errors.New("control characters prohibited")
		}
	}
	return result, nil
}

func list(value any, maximum int) ([]any, error) {
	result, ok := value.([]any)
	if !ok || len(result) > maximum {
		return nil, errors.New("bounded array required")
	}
	return result, nil
}

func stringsList(value any) ([]string, error) {
	if item, ok := value.(string); ok {
		if _, err := text(item); err != nil {
			return nil, err
		}
		return []string{item}, nil
	}
	items, err := list(value, 100)
	if err != nil || len(items) == 0 {
		return nil, errors.New("nonempty string array required")
	}
	result := make([]string, 0, len(items))
	for _, item := range items {
		parsed, err := text(item)
		if err != nil {
			return nil, err
		}
		result = append(result, parsed)
	}
	return result, nil
}

func integer(value any, minimum, maximum int) (int, error) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, errors.New("JSON integer required")
	}
	parsed, err := strconv.Atoi(string(number))
	if err != nil || parsed < minimum || parsed > maximum {
		return 0, errors.New("integer outside bounds")
	}
	return parsed, nil
}

func statements(value any, trust bool) error {
	items, err := list(value, 100)
	if err != nil {
		return err
	}
	for _, item := range items {
		last := "Resource"
		if trust {
			last = "Principal"
		}
		statement, err := object(item, []string{"Effect", "Action", last}, "Sid", "Condition")
		if err != nil {
			return err
		}
		if statement["Effect"] != "Allow" && statement["Effect"] != "Deny" {
			return errors.New("explicit effect required")
		}
		if _, err = stringsList(statement["Action"]); err != nil {
			return err
		}
		if trust {
			actions, _ := stringsList(statement["Action"])
			known := map[string]bool{"sts:AssumeRole": true, "sts:AssumeRoleWithWebIdentity": true, "sts:AssumeRoleWithSAML": true, "sts:TagSession": true, "sts:SetSourceIdentity": true}
			for _, action := range actions {
				if !known[action] {
					return errors.New("unsupported trust action")
				}
			}
		}
		if sid, ok := statement["Sid"]; ok {
			if _, err = text(sid); err != nil {
				return err
			}
		}
		if trust {
			if principal, ok := statement[last].(string); ok {
				if principal != "*" {
					return errors.New("literal principal must be wildcard")
				}
			} else {
				principal, err := object(statement[last], nil, "AWS", "Service", "Federated")
				if err != nil || len(principal) == 0 {
					return errors.New("principal object required")
				}
				for _, values := range principal {
					if _, err = stringsList(values); err != nil {
						return err
					}
				}
			}
		} else if _, err = stringsList(statement[last]); err != nil {
			return err
		}
		if condition, ok := statement["Condition"]; ok {
			operators, err := object(condition, nil, "StringEquals", "StringLike", "ArnEquals", "ArnLike", "Bool", "IpAddress", "NotIpAddress")
			if err != nil {
				return err
			}
			for _, clauses := range operators {
				values, ok := clauses.(map[string]any)
				if !ok || len(values) == 0 || len(values) > 32 {
					return errors.New("bounded condition clauses required")
				}
				for key, value := range values {
					if _, err = text(key); err != nil {
						return err
					}
					if _, err = stringsList(value); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// Validate rejects missing facts. The executable cannot convert an arbitrary
// JSON object, a null policy or an unknown resource into a clean finding list.
func Validate(value any) error {
	input, err := object(value, []string{"schema", "resources", "controls", "scope"})
	if err != nil {
		return err
	}
	if input["schema"] != "policy-weave-facts/v1" {
		return errors.New("unsupported fact schema")
	}
	controls, err := object(input["controls"], Rules)
	if err != nil {
		return err
	}
	for _, enabled := range controls {
		if _, ok := enabled.(bool); !ok {
			return errors.New("boolean control selection required")
		}
	}
	scope, err := object(input["scope"], []string{"audience", "subjects", "admin_ports"})
	if err != nil {
		return err
	}
	if _, err = text(scope["audience"]); err != nil {
		return err
	}
	subjects, err := stringsList(scope["subjects"])
	if err != nil || len(subjects) > 32 {
		return errors.New("bounded subject list required")
	}
	seenSubject := map[string]bool{}
	for _, subject := range subjects {
		if strings.ContainsAny(subject, "*?") || seenSubject[subject] {
			return errors.New("distinct exact subjects required")
		}
		seenSubject[subject] = true
	}
	ports, err := list(scope["admin_ports"], 32)
	if err != nil || len(ports) == 0 {
		return errors.New("bounded port list required")
	}
	seenPort := map[int]bool{}
	for _, value := range ports {
		port, err := integer(value, 1, 65535)
		if err != nil || seenPort[port] {
			return errors.New("distinct valid ports required")
		}
		seenPort[port] = true
	}
	resources, err := list(input["resources"], 300)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, item := range resources {
		resource, err := object(item, []string{"address", "type", "trust", "permissions", "network"})
		if err != nil {
			return err
		}
		address, err := text(resource["address"])
		if err != nil || seen[address] {
			return errors.New("distinct resource address required")
		}
		seen[address] = true
		kind, err := text(resource["type"])
		if err != nil {
			return err
		}
		if err = statements(resource["trust"], true); err != nil {
			return fmt.Errorf("trust facts: %w", err)
		}
		if err = statements(resource["permissions"], false); err != nil {
			return fmt.Errorf("permission facts: %w", err)
		}
		trust, _ := list(resource["trust"], 100)
		permission, _ := list(resource["permissions"], 100)
		network, ok := resource["network"].(map[string]any)
		if !ok {
			return errors.New("network object required")
		}
		switch kind {
		case "aws_iam_role":
			if len(trust) == 0 || len(permission) != 0 || len(network) != 0 {
				return errors.New("role fact shape invalid")
			}
		case "aws_iam_policy", "aws_iam_role_policy":
			if len(permission) == 0 || len(trust) != 0 || len(network) != 0 {
				return errors.New("policy fact shape invalid")
			}
		case "aws_iam_access_key":
			if len(permission)+len(trust)+len(network) != 0 {
				return errors.New("access-key fact shape invalid")
			}
		case "aws_vpc_security_group_ingress_rule":
			if len(permission)+len(trust) != 0 {
				return errors.New("network fact shape invalid")
			}
			if err = validateNetwork(network); err != nil {
				return err
			}
		default:
			return errors.New("unsupported resource type")
		}
	}
	return nil
}
