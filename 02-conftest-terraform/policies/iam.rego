package security.iam

deny[msg] {
  input.resource_changes[_].type == "aws_iam_policy"
  some i, s
  p := input.resource_changes[i]
  s := p.change.after.policy.Statement[_]
  s.Action == "*"
  msg := sprintf("IAM policy %v must not use Action *", [p.address])
}
