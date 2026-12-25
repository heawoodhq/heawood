package aws

// The AWS managed policies most likely to matter when a change attaches one
// that the account does not use yet, so that its document was not collected.
var wellKnownPolicies = map[string]string{
	"AdministratorAccess":     `{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`,
	"PowerUserAccess":         `{"Statement":{"Effect":"Allow","NotAction":["iam:*","organizations:*","account:*"],"Resource":"*"}}`,
	"IAMFullAccess":           `{"Statement":{"Effect":"Allow","Action":["iam:*","organizations:DescribeAccount","organizations:ListAccounts"],"Resource":"*"}}`,
	"AmazonS3FullAccess":      `{"Statement":{"Effect":"Allow","Action":["s3:*","s3-object-lambda:*"],"Resource":"*"}}`,
	"AmazonS3ReadOnlyAccess":  `{"Statement":{"Effect":"Allow","Action":["s3:Get*","s3:List*","s3:Describe*"],"Resource":"*"}}`,
	"SecretsManagerReadWrite": `{"Statement":{"Effect":"Allow","Action":"secretsmanager:*","Resource":"*"}}`,
	"AmazonSSMFullAccess":     `{"Statement":{"Effect":"Allow","Action":["ssm:*","ec2messages:*","ssmmessages:*"],"Resource":"*"}}`,
}
