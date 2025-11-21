package security.ebs

deny[msg] {
  input.resource_changes[_].type == "aws_ebs_volume"
  some i
  v := input.resource_changes[i]
  not v.change.after.encrypted
  msg := sprintf("EBS volume %v must be encrypted", [v.address])
}
