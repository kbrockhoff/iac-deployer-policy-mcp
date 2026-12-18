"""AWS SDK for Go v2 package names whose catalog (Boto3) client name is not simply the
package name with hyphens removed. Everything else resolves automatically
(e.g. 'ecrpublic' -> 'ecr-public', 'acmpca' -> 'acm-pca')."""

GO_PACKAGE_CLIENT_OVERRIDES: dict[str, str] = {
    "cloudwatchevents": "events",
    "cloudwatchlogs": "logs",
    "cognitoidentityprovider": "cognito-idp",
    "configservice": "config",
    "costandusagereportservice": "cur",
    "costexplorer": "ce",
    "databasemigrationservice": "dms",
    "directoryservice": "ds",
    "directoryservicedata": "ds-data",
    "elasticloadbalancing": "elb",
    "elasticloadbalancingv2": "elbv2",
    "elasticsearchservice": "es",
    "eventbridge": "events",
    "iotdataplane": "iot-data",
    "lexmodelbuildingservice": "lex-models",
    "lexmodelsv2": "lexv2-models",
    "marketplaceentitlementservice": "marketplace-entitlement",
    "serverlessapplicationrepository": "serverlessrepo",
    "sfn": "stepfunctions",
}
