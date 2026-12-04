# AWS

Rules for Wazuh's native [AWS integration](https://documentation.wazuh.com/current/cloud-security/amazon/index.html): CloudTrail, GuardDuty and Security Hub through the `aws-s3` module, and AWS WAF events from CloudWatch.

`100030-amazon_aws_cloudwatch.xml` (100030-100031) covers AWS WAF events read from CloudWatch.

## CloudTrail, GuardDuty and Security Hub (202200-202299)

Wazuh's own AWS rules keep CloudTrail at level 3-5 and GuardDuty at 10 at most. These raise the
events that matter to 12 and above, and leave Wazuh's own alerts below 12 unchanged.

| Rule | Level | What it detects |
|---|---|---|
| 202200 | 13 | CloudTrail logging stopped, deleted or changed (StopLogging, DeleteTrail, UpdateTrail, PutEventSelectors) |
| 202201 | 13 | Detection or recording turned off: GuardDuty detector, VPC flow logs, Security Hub, AWS Config |
| 202202 | 12 | Root account used |
| 202203 | 12 | Console sign-in without MFA (IAM users and root) |
| 202204 | 12 | Repeated console sign-in failures (Wazuh's 80255, raised) |
| 202205-202207 | 12 | Access key created, console password set, MFA device removed |
| 202208 | 13 | AdministratorAccess attached to a user, group or role |
| 202209 | 12 | Inline policy written |
| 202210 | 12 | Security group opened to 0.0.0.0/0 or ::/0 |
| 202211, 202212 | 12 | S3 public-access block removed, bucket policy or ACL changed |
| 202213 | 12 | KMS key disabled or scheduled for deletion |
| 202216 | 5 | 202202 or 202205-202213 refused (an `errorCode`). Refused calls go on to the Agentic AI AWS rules when one matches: denied calls to 210101, EC2 DryRun tests to 210100, ARTEX user agents to 210102 (12) |
| 202217, 202218 | 3 | AWS itself acting for the root account (`invokedBy` an AWS service, or a service event) |
| 202220 | 13 | GuardDuty finding of severity 7 or more |
| 202221 | 12 | GuardDuty finding of severity 4 to 6.9, except reconnaissance and port probes |
| 202225 | 12 | Security Hub control failed, high or critical, for the controls Wazuh has no rule of its own for |
| 202226 | 7 | The same, medium or low |

Wazuh's GuardDuty rules pick a level by searching the severity's digits (a severity of 1.7 matches
"7"); 202220 and 202221 read the number.

A call made with an ARTEX user agent (an agentic AI attack framework) alerts as Agentic AI rule 210102
at 12 instead of the level-12 rules above. The level-13 rules (202200, 202201, 202208) keep their alert.

## Requirements

Wazuh's [aws-s3 module](https://documentation.wazuh.com/current/cloud-security/amazon/services/index.html),
for example:

```xml
<wodle name="aws-s3">
  <disabled>no</disabled>
  <interval>10m</interval>
  <run_on_start>yes</run_on_start>
  <skip_on_error>yes</skip_on_error>
  <bucket type="cloudtrail">
    <name>CLOUDTRAIL-BUCKET</name>
    <aws_profile>default</aws_profile>
  </bucket>
  <bucket type="guardduty">
    <name>GUARDDUTY-BUCKET</name>
    <aws_profile>default</aws_profile>
  </bucket>
  <subscriber type="security_hub">
    <sqs_name>SECURITY-HUB-QUEUE</sqs_name>
    <aws_profile>default</aws_profile>
  </subscriber>
</wodle>
```

The CloudTrail rules hang under 80200 too, so they also see event names that are not in Wazuh's
`etc/lists/amazon/aws-eventnames` list (DeleteTrail, DeleteDetector and others are not).

## Tests

See [`tests/`](../tests/README.md).
