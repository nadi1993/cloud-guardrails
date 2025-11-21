package security.s3

deny[msg] {
  input.resource_changes[_].type == "aws_s3_bucket"
  some i
  bucket := input.resource_changes[i]
  bucket.change.after.acl == "public-read"
  msg := sprintf("S3 bucket %v cannot be public-read", [bucket.address])
}
