# IAM Least-Privilege & Identity Architecture

## 1. Identity Governance & Zero Trust IAM Principles
Identity is the primary security perimeter in a modern hybrid cloud. In this architecture:
1. **Zero Long-Term Access Keys**: Interactive users (faculty, engineers, admins) authenticate using federated Single Sign-On (SSO) with Multi-Factor Authentication (MFA) and assume short-lived AWS Security Token Service (STS) credentials (max 1 hour duration).
2. **Least-Privilege Scoping**: Policies explicitly enumerate allowed `Action` lists (e.g., `s3:GetObject`, `ec2:DescribeInstances`). Wildcards (`"Action": "*"`) are forbidden.
3. **Resource-Level Restrictions**: Every permission is bounded by specific ARN identifiers rather than `"Resource": "*"`.
4. **Conditional Access Controls**: Sensitive operations require `aws:MultiFactorAuthPresent: true` and enforce source IP whitelisting (`aws:SourceIP`).
5. **Separation of Duties (SoD)**: Developers cannot modify firewall rules; Network administrators cannot access database contents; Students cannot access faculty or research resources.

---

## 2. Defined Organizational Roles & Permission Boundaries

```
User / Persona            Assumed IAM Role             Permissions Scope                               MFA Required
--------------------------------------------------------------------------------------------------------------------
Enrolled Student          Role-StudentWorkload-ReadOnly  Read personal course files in S3 Student bucket  No (OAuth2)
Faculty Member            Role-Faculty-LMSAdmin          Manage LMS courses, upload syllabus, read grades YES (TOTP/FIDO2)
Research Scientist        Role-ResearchData-Scientist    Read/Write research bucket, launch HPC pods      YES (Hardware Key)
DevOps Engineer           Role-App-Deployment            Deploy container pods in student & teaching NS   YES
Database Administrator    Role-DB-Administrator          Manage RDS snapshots, maintenance window         YES (Multi-Person)
Security Auditor (SecOps) Role-SecOps-Auditor            Read CloudTrail, VPC Flow Logs, GuardDuty alarms YES
```

---

## 3. Temporary Credential & MFA Enforcement Mechanism
For administrative tasks, users execute an STS assume-role command:
```bash
aws sts assume-role \
  --role-arn "arn:aws:iam::123456789012:role/Role-Faculty-LMSAdmin" \
  --role-session-name "FacultySession" \
  --serial-number "arn:aws:iam::123456789012:mfa/faculty-user" \
  --token-code 123456 \
  --duration-seconds 3600
```
This returns a temporary `AccessKeyId`, `SecretAccessKey`, and `SessionToken` that automatically expires after 60 minutes, neutralizing credential harvesting attacks.
