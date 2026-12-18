"""What each AWS rule is based on, and what can happen when the problem stays."""

# Rule ID -> (API call that shows the problem, impact)
RULES: dict[str, tuple[str, str]] = {
    "S3-NO-PUBLIC-ACCESS-BLOCK": (
        "s3:GetBucketPublicAccessBlock",
        "One wrong policy or ACL is enough to make the bucket public",
    ),
    "S3-PUBLIC-ACCESS-BLOCK": (
        "s3:GetBucketPublicAccessBlock",
        "One wrong policy or ACL is enough to make the bucket public",
    ),
    "S3-PUBLIC-POLICY": (
        "s3:GetBucketPolicyStatus",
        "Anyone on the internet can use the actions that the policy allows",
    ),
    "S3-PUBLIC-ACL": (
        "s3:GetBucketAcl",
        "Anyone on the internet has the permissions that the ACL grants",
    ),
    "S3-NO-TLS-POLICY": (
        "s3:GetBucketPolicy",
        "Objects can be read or changed on the way when a client uses plain HTTP",
    ),
    "S3-NO-ENCRYPTION": ("s3:GetEncryptionConfiguration", "Objects are stored unencrypted"),
    "S3-NO-VERSIONING": (
        "s3:GetBucketVersioning",
        "Deleted or overwritten objects cannot be restored",
    ),
    "S3-NO-LOGGING": ("s3:GetBucketLogging", "Access to objects cannot be investigated later"),
    "EC2-DEFAULT-SG-RULES": (
        "ec2:DescribeSecurityGroups",
        "Resources created without a security group can reach each other",
    ),
    "EC2-SG-OPEN-SENSITIVE-PORT": (
        "ec2:DescribeSecurityGroups",
        "Every host with this group and a public address can be attacked over SSH or RDP",
    ),
    "EC2-SG-OPEN-SENSITIVE-PORT-IPV6": (
        "ec2:DescribeSecurityGroups",
        "Every host with this group and an IPv6 address can be attacked over SSH or RDP",
    ),
    "EC2-SG-OPEN-DATA-PORT": (
        "ec2:DescribeSecurityGroups",
        "Every host with this group and a public address offers its data service to the internet",
    ),
    "EC2-SG-OPEN-WEB": ("ec2:DescribeSecurityGroups", "None for a public web server"),
    "EC2-SG-OPEN-TO-WORLD": (
        "ec2:DescribeSecurityGroups",
        "Every host with this group and a public address offers this port to the internet",
    ),
    "EC2-EBS-DEFAULT-ENCRYPTION": (
        "ec2:GetEbsEncryptionByDefault",
        "New volumes are unencrypted unless someone remembers to ask for it",
    ),
    "EC2-EBS-NOT-ENCRYPTED": (
        "ec2:DescribeVolumes",
        "Whoever gets a snapshot of the volume can read the data",
    ),
    "EC2-IMDSV1-ENABLED": (
        "ec2:DescribeInstances",
        "A server-side request forgery in the application can expose the role's credentials",
    ),
    "EC2-PUBLIC-AMI": ("ec2:DescribeImages", "Anyone can read the content of the image"),
    "EC2-PUBLIC-SNAPSHOT": ("ec2:DescribeSnapshots", "Anyone can read the data of the volume"),
    "IAM-ROOT-ACCESS-KEY": (
        "iam:GetAccountSummary",
        "A leaked root key gives unlimited access that no policy can restrict",
    ),
    "IAM-ROOT-NO-MFA": (
        "iam:GetAccountSummary",
        "The root password alone is enough to take over the account",
    ),
    "IAM-NO-PASSWORD-POLICY": ("iam:GetAccountPasswordPolicy", "Users can choose weak passwords"),
    "IAM-WEAK-PASSWORD-POLICY": ("iam:GetAccountPasswordPolicy", "Users can choose weak passwords"),
    "IAM-PASSWORD-REUSE": (
        "iam:GetAccountPasswordPolicy",
        "A password that leaked earlier can be set again",
    ),
    "IAM-USER-NO-MFA": ("iam:ListMFADevices", "The password alone is enough to sign in"),
    "IAM-UNUSED-CREDENTIAL": (
        "iam:GetAccessKeyLastUsed, iam:ListUsers",
        "Nobody notices when an unused credential is abused",
    ),
    "IAM-USER-DIRECT-POLICY": (
        "iam:ListAttachedUserPolicies",
        "Permissions that are spread over users are easily forgotten in a review",
    ),
    "IAM-ACCESS-KEY-OLD": ("iam:ListAccessKeys", "A key that leaked long ago still works"),
    "RDS-PUBLIC-ACCESS": (
        "rds:DescribeDBInstances",
        "If a security group allows it, the database can be reached from the internet",
    ),
    "RDS-NO-ENCRYPTION": (
        "rds:DescribeDBInstances",
        "Storage, backups and snapshots are unencrypted",
    ),
    "RDS-LOW-BACKUP-RETENTION": (
        "rds:DescribeDBInstances",
        "Damage that is noticed late cannot be undone",
    ),
    "RDS-NO-MINOR-UPGRADE": ("rds:DescribeDBInstances", "Security fixes are installed late"),
    "LAMBDA-OUTDATED-RUNTIME": (
        "lambda:ListFunctions",
        "Known vulnerabilities in the runtime are not fixed",
    ),
    "LAMBDA-ENV-SECRET": (
        "lambda:ListFunctions",
        "Everyone who can read the configuration of the function can use the secret",
    ),
    "LAMBDA-PUBLIC": (
        "lambda:GetPolicy",
        "Anyone can run the function with the permissions of its role",
    ),
    "VPC-NO-FLOW-LOGS": (
        "ec2:DescribeFlowLogs",
        "Network connections cannot be investigated after an incident",
    ),
    "CLOUDTRAIL-NOT-LOGGING": (
        "cloudtrail:GetTrailStatus",
        "API calls are not recorded, so an attack leaves no trace",
    ),
    "CLOUDTRAIL-NO-LOG-VALIDATION": (
        "cloudtrail:DescribeTrails",
        "Changes to log files cannot be detected",
    ),
    "CLOUDTRAIL-NO-KMS": (
        "cloudtrail:DescribeTrails",
        "Everyone who can read the bucket can read the logs",
    ),
    "CLOUDTRAIL-NOT-ENABLED": (
        "cloudtrail:DescribeTrails",
        "API calls are kept for 90 days only and cannot be alerted on",
    ),
    "CLOUDTRAIL-NOT-MULTIREGION": (
        "cloudtrail:GetEventSelectors",
        "Activity in some regions, or some kinds of API calls, is not recorded",
    ),
    "KMS-NO-ROTATION": (
        "kms:GetKeyRotationStatus",
        "One key protects all data for its whole lifetime",
    ),
    "GUARDDUTY-NOT-ENABLED": (
        "guardduty:ListDetectors",
        "Stolen credentials and malware are not detected",
    ),
}
