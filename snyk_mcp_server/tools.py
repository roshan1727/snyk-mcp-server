"""MCP Tools for Snyk - Each tool wraps Snyk API operations with detailed docstrings."""

import json
from typing import Dict, Any, Optional
from .snyk_client import SnykClient


def create_snyk_client(api_token: Optional[str] = None,
                       oauth_token_url: Optional[str] = None,
                       oauth_client_id: Optional[str] = None,
                       oauth_client_secret: Optional[str] = None) -> SnykClient:
    """Create and return a Snyk API client."""
    return SnykClient(api_token=api_token,
                      oauth_token_url=oauth_token_url,
                      client_id=oauth_client_id,
                      client_secret=oauth_client_secret)


# ==================== Project Tools ====================

def list_projects(org_id: str, name: Optional[str] = None,
                  api_token: Optional[str] = None) -> str:
    """
    List all projects in a Snyk organization.

    This tool retrieves all projects associated with a Snyk organization.
    Use this to discover what repositories/packages are being monitored by Snyk.

    Args:
        org_id: The Snyk organization ID (required)
        name: Optional filter to search for projects by name
        api_token: Optional Snyk API token (defaults to SNYK_TOKEN env var)

    Returns:
        JSON string containing list of projects with their IDs, names, and status

    Example:
        list_projects(org_id="abc-123-def")
        list_projects(org_id="abc-123-def", name="my-app")
    """
    client = create_snyk_client(api_token)
    filters = {"name": name} if name else None
    result = client.list_projects(org_id, filters)
    return json.dumps(result, indent=2)


def get_project(org_id: str, project_id: str,
                api_token: Optional[str] = None) -> str:
    """
    Get detailed information about a specific Snyk project.

    This tool returns comprehensive details about a single project including
    its configuration, current vulnerability counts, and scan history.

    Args:
        org_id: The Snyk organization ID (required)
        project_id: The project ID to retrieve details for (required)
        api_token: Optional Snyk API token (defaults to SNYK_TOKEN env var)

    Returns:
        JSON string containing project details including:
        - Project name and type
        - Branch information
        - Vulnerability counts by severity
        - Last tested date
        - Import status

    Example:
        get_project(org_id="abc-123-def", project_id="xyz-789-ghi")
    """
    client = create_snyk_client(api_token)
    result = client.get_project(org_id, project_id)
    return json.dumps(result, indent=2)


def delete_project(org_id: str, project_id: str,
                   api_token: Optional[str] = None) -> str:
    """
    Delete a project from Snyk monitoring.

    This tool removes a project from Snyk. This is a destructive operation
    and should be used with caution. The project's vulnerability history
    will be permanently deleted.

    Args:
        org_id: The Snyk organization ID (required)
        project_id: The project ID to delete (required)
        api_token: Optional Snyk API token (defaults to SNYK_TOKEN env var)

    Returns:
        JSON string with success confirmation or error message

    Example:
        delete_project(org_id="abc-123-def", project_id="xyz-789-ghi")
    """
    client = create_snyk_client(api_token)
    result = client.delete_project(org_id, project_id)
    return json.dumps(result, indent=2)


# ==================== Issue Tools ====================

def get_project_issues(org_id: str, project_id: str,
                       issue_type: Optional[str] = None,
                       severity: Optional[str] = None,
                       api_token: Optional[str] = None) -> str:
    """
    Get all issues (vulnerabilities) for a specific project.

    This tool retrieves all security issues found in a project, including
    vulnerabilities, license issues, and configuration problems.

    Args:
        org_id: The Snyk organization ID (required)
        project_id: The project ID to get issues for (required)
        issue_type: Optional filter for issue type (vuln, license, config)
        severity: Optional filter for severity (critical, high, medium, low)
        api_token: Optional Snyk API token (defaults to SNYK_TOKEN env var)

    Returns:
        JSON string containing all issues with:
        - Issue ID, title, and description
        - Severity level
        - Package affected
        - CVE/CWE identifiers
        - Remediation information

    Example:
        get_project_issues(org_id="abc-123-def", project_id="xyz-789-ghi")
        get_project_issues(org_id="abc-123-def", project_id="xyz-789-ghi",
                          severity="critical", issue_type="vuln")
    """
    client = create_snyk_client(api_token)
    filters = {}
    if issue_type:
        filters["type"] = issue_type
    if severity:
        filters["severity"] = severity
    filters = filters if filters else None
    result = client.get_project_issues(org_id, project_id, filters)
    return json.dumps(result, indent=2)


def get_issue_details(org_id: str, issue_id: str,
                      api_token: Optional[str] = None) -> str:
    """
    Get detailed information about a specific security issue.

    This tool returns comprehensive details about a single vulnerability
    or security issue, including all known references, CVSS scores, and
    available fixes.

    Args:
        org_id: The Snyk organization ID (required)
        issue_id: The issue ID (e.g., "SNYK-XXXX-12345") (required)
        api_token: Optional Snyk API token (defaults to SNYK_TOKEN env var)

    Returns:
        JSON string containing:
        - Full issue title and description
        - CVE/CWE identifiers
        - CVSS score and severity
        - Affected versions
        - Available remediation paths
        - References to external advisories

    Example:
        get_issue_details(org_id="abc-123-def", issue_id="SNYK-JS-LODASH-5678")
    """
    client = create_snyk_client(api_token)
    result = client.get_issue_details(org_id, issue_id)
    return json.dumps(result, indent=2)


# ==================== Dependency Tools ====================

def get_dependencies(org_id: str, project_id: str,
                     api_token: Optional[str] = None) -> str:
    """
    Get all dependencies for a project.

    This tool lists all direct and transitive dependencies that Snyk has
    identified in your project, including their versions.

    Args:
        org_id: The Snyk organization ID (required)
        project_id: The project ID to get dependencies for (required)
        api_token: Optional Snyk API token (defaults to SNYK_TOKEN env var)

    Returns:
        JSON string containing:
        - List of all dependencies
        - Version information
        - Dependency tree structure
        - License information per dependency

    Example:
        get_dependencies(org_id="abc-123-def", project_id="xyz-789-ghi")
    """
    client = create_snyk_client(api_token)
    result = client.get_dependencies(org_id, project_id)
    return json.dumps(result, indent=2)


# ==================== Test Tools ====================

def test_npm_package(org_id: str, package_name: str,
                     package_version: Optional[str] = None,
                     api_token: Optional[str] = None) -> str:
    """
    Test an npm package for known vulnerabilities without adding it to Snyk.

    This tool queries Snyk's vulnerability database for an npm package to
    find existing security issues. Use this for quick security checks.

    Args:
        org_id: The Snyk organization ID (required)
        package_name: The npm package name to test (required)
        package_version: Optional specific version to test
        api_token: Optional Snyk API token (defaults to SNYK_TOKEN env var)

    Returns:
        JSON string containing:
        - List of vulnerabilities found
        - Vulnerability details (severity, CVE, description)
        - Remediation recommendations
        - Package metadata

    Example:
        test_npm_package(org_id="abc-123-def", package_name="express")
        test_npm_package(org_id="abc-123-def", package_name="react",
                        package_version="18.2.0")
    """
    client = create_snyk_client(api_token)
    result = client.test_npm(org_id, package_name, package_version)
    return json.dumps(result, indent=2)


def test_pypi_package(org_id: str, package_name: str,
                       package_version: Optional[str] = None,
                       api_token: Optional[str] = None) -> str:
    """
    Test a PyPI (Python) package for known vulnerabilities.

    This tool queries Snyk's vulnerability database for a Python package to
    find existing security issues in Python packages.

    Args:
        org_id: The Snyk organization ID (required)
        package_name: The PyPI package name to test (required)
        package_version: Optional specific version to test
        api_token: Optional Snyk API token (defaults to SNYK_TOKEN env var)

    Returns:
        JSON string containing:
        - List of vulnerabilities found
        - Vulnerability details
        - Affected version ranges
        - Remediation recommendations

    Example:
        test_pypi_package(org_id="abc-123-def", package_name="django")
        test_pypi_package(org_id="abc-123-def", package_name="requests",
                          package_version="2.28.0")
    """
    client = create_snyk_client(api_token)
    result = client.test_pypi(org_id, package_name, package_version)
    return json.dumps(result, indent=2)


def test_maven_package(org_id: str, group_id: str, artifact_id: str,
                       version: Optional[str] = None,
                       api_token: Optional[str] = None) -> str:
    """
    Test a Maven (Java) package for known vulnerabilities.

    This tool queries Snyk's vulnerability database for a Maven/Gradle artifact
    to find security issues in Java dependencies.

    Args:
        org_id: The Snyk organization ID (required)
        group_id: Maven group ID (e.g., "org.apache.commons") (required)
        artifact_id: Maven artifact ID (e.g., "commons-lang3") (required)
        version: Optional specific version to test
        api_token: Optional Snyk API token (defaults to SNYK_TOKEN env var)

    Returns:
        JSON string containing:
        - List of vulnerabilities found
        - Java/Maven specific vulnerability details
        - Affected version ranges
        - Available upgrades

    Example:
        test_maven_package(org_id="abc-123-def",
                          group_id="org.apache.commons",
                          artifact_id="commons-lang3")
        test_maven_package(org_id="abc-123-def",
                          group_id="org.springframework",
                          artifact_id="spring-core",
                          version="5.3.0")
    """
    client = create_snyk_client(api_token)
    result = client.test_maven(org_id, group_id, artifact_id, version)
    return json.dumps(result, indent=2)


def test_container_image(org_id: str, image_name: str,
                         tag: Optional[str] = None,
                         api_token: Optional[str] = None) -> str:
    """
    Test a container image for OS-level vulnerabilities.

    This tool analyzes a container image (Docker/OCI) for known vulnerabilities
    in the operating system and base packages.

    Args:
        org_id: The Snyk organization ID (required)
        image_name: Container image name (e.g., "nginx") (required)
        tag: Optional image tag (e.g., "latest", "1.21")
        api_token: Optional Snyk API token (defaults to SNYK_TOKEN env var)

    Returns:
        JSON string containing:
        - OS vulnerabilities found
        - Container configuration issues
        - Vulnerability details by severity
        - Remediation recommendations (base image upgrades)

    Example:
        test_container_image(org_id="abc-123-def", image_name="nginx")
        test_container_image(org_id="abc-123-def", image_name="node",
                            tag="18-alpine")
    """
    client = create_snyk_client(api_token)
    result = client.test_container(org_id, image_name, tag)
    return json.dumps(result, indent=2)


def test_terraform(org_id: str, file_content: str,
                   api_token: Optional[str] = None) -> str:
    """
    Test Terraform infrastructure code for security misconfigurations.

    This tool analyzes Terraform configuration files for security issues
    including insecure resources, missing encryption, and compliance violations.

    Args:
        org_id: The Snyk organization ID (required)
        file_content: The Terraform file content as a string (required)
        api_token: Optional Snyk API token (defaults to SNYK_TOKEN env var)

    Returns:
        JSON string containing:
        - Infrastructure as Code security issues
        - Issue severity and description
        - Line numbers in the Terraform code
        - Remediation guidance

    Example:
        test_terraform(org_id="abc-123-def", file_content="resource \"aws_s3_bucket\" ...")
    """
    client = create_snyk_client(api_token)
    result = client.test_terraform(org_id, file_content)
    return json.dumps(result, indent=2)


def test_kubernetes(org_id: str, file_content: str,
                    api_token: Optional[str] = None) -> str:
    """
    Test Kubernetes manifests for security misconfigurations.

    This tool analyzes Kubernetes YAML manifests for security issues such as
    overly permissive RBAC, insecure container configurations, and network
    policy violations.

    Args:
        org_id: The Snyk organization ID (required)
        file_content: The Kubernetes manifest content as a string (required)
        api_token: Optional Snyk API token (defaults to SNYK_TOKEN env var)

    Returns:
        JSON string containing:
        - Kubernetes security issues
        - Issue severity and description
        - Affected resource types
        - Remediation guidance

    Example:
        test_kubernetes(org_id="abc-123-def", file_content="apiVersion: v1 kind: Pod ...")
    """
    client = create_snyk_client(api_token)
    result = client.test_kubernetes(org_id, file_content)
    return json.dumps(result, indent=2)


def test_cloudformation(org_id: str, file_content: str,
                        api_token: Optional[str] = None) -> str:
    """
    Test CloudFormation templates for security misconfigurations.

    This tool analyzes AWS CloudFormation templates for security issues
    including insecure IAM roles, missing encryption, and compliance violations.

    Args:
        org_id: The Snyk organization ID (required)
        file_content: The CloudFormation template content as a string (required)
        api_token: Optional Snyk API token (defaults to SNYK_TOKEN env var)

    Returns:
        JSON string containing:
        - CloudFormation security issues
        - Issue severity and description
        - Affected resource types
        - Remediation guidance

    Example:
        test_cloudformation(org_id="abc-123-def", file_content="AWSTemplateFormatVersion: ...")
    """
    client = create_snyk_client(api_token)
    result = client.test_cloud_config(org_id, file_content, "cloudformation")
    return json.dumps(result, indent=2)


def test_arm(org_id: str, file_content: str,
             api_token: Optional[str] = None) -> str:
    """
    Test Azure Resource Manager (ARM) templates for security misconfigurations.

    This tool analyzes ARM templates for security issues in Azure resources.

    Args:
        org_id: The Snyk organization ID (required)
        file_content: The ARM template content as a string (required)
        api_token: Optional Snyk API token (defaults to SNYK_TOKEN env var)

    Returns:
        JSON string containing:
        - ARM template security issues
        - Issue severity and description
        - Remediation guidance

    Example:
        test_arm(org_id="abc-123-def", file_content="{ \"$schema\": \"...\" ...")
    """
    client = create_snyk_client(api_token)
    result = client.test_cloud_config(org_id, file_content, "arm")
    return json.dumps(result, indent=2)


# ==================== Monitor Tools ====================

def monitor_project(org_id: str, project_id: str,
                    api_token: Optional[str] = None) -> str:
    """
    Capture and monitor the current state of a project for vulnerabilities.

    This tool takes a snapshot of the project's dependencies and monitors
    it for newly discovered vulnerabilities. Use after testing to enable
    continuous monitoring.

    Args:
        org_id: The Snyk organization ID (required)
        project_id: The project ID to monitor (required)
        api_token: Optional Snyk API token (defaults to SNYK_TOKEN env var)

    Returns:
        JSON string containing:
        - Project monitoring status
        - Snapshot ID
        - Dependency count
        - Initial vulnerability summary

    Example:
        monitor_project(org_id="abc-123-def", project_id="xyz-789-ghi")
    """
    client = create_snyk_client(api_token)
    result = client.monitor_project(org_id, project_id)
    return json.dumps(result, indent=2)


# ==================== Organization Tools ====================

def list_organizations(api_token: Optional[str] = None) -> str:
    """
    List all Snyk organizations the authenticated user has access to.

    This tool returns all organizations where the user has at least
    read access. Use this to discover available organizations and their IDs.

    Args:
        api_token: Optional Snyk API token (defaults to SNYK_TOKEN env var)

    Returns:
        JSON string containing:
        - List of organizations
        - Organization IDs, names, and settings
        - User roles in each organization

    Example:
        list_organizations()
    """
    client = create_snyk_client(api_token)
    result = client.list_orgs()
    return json.dumps(result, indent=2)


def get_organization(org_id: str,
                     api_token: Optional[str] = None) -> str:
    """
    Get details about a specific Snyk organization.

    This tool returns comprehensive information about an organization
    including its settings, member count, and subscription details.

    Args:
        org_id: The Snyk organization ID (required)
        api_token: Optional Snyk API token (defaults to SNYK_TOKEN env var)

    Returns:
        JSON string containing:
        - Organization name and ID
        - Settings and preferences
        - Subscription information
        - Group membership (if applicable)

    Example:
        get_organization(org_id="abc-123-def")
    """
    client = create_snyk_client(api_token)
    result = client.get_org(org_id)
    return json.dumps(result, indent=2)


# ==================== Target Tools ====================

def list_targets(org_id: str,
                 api_token: Optional[str] = None) -> str:
    """
    List all targets (repositories/projects) in a Snyk organization.

    This tool shows all the code repositories and projects that have been
    imported into Snyk for the organization.

    Args:
        org_id: The Snyk organization ID (required)
        api_token: Optional Snyk API token (defaults to SNYK_TOKEN env var)

    Returns:
        JSON string containing:
        - List of targets
        - Target type (GitHub, GitLab, etc.)
        - Remote repository information
        - Import status

    Example:
        list_targets(org_id="abc-123-def")
    """
    client = create_snyk_client(api_token)
    result = client.list_targets(org_id)
    return json.dumps(result, indent=2)


# ==================== Reporting Tools ====================

def get_vulnerability_report(org_id: str,
                             severity: Optional[str] = None,
                             api_token: Optional[str] = None) -> str:
    """
    Get a vulnerability report for an organization.

    This tool generates a comprehensive report of all vulnerabilities
    across all projects in an organization.

    Args:
        org_id: The Snyk organization ID (required)
        severity: Optional filter for severity (critical, high, medium, low)
        api_token: Optional Snyk API token (defaults to SNYK_TOKEN env var)

    Returns:
        JSON string containing:
        - Total vulnerability counts by severity
        - Breakdown by project
        - Trend information
        - Top vulnerable packages

    Example:
        get_vulnerability_report(org_id="abc-123-def")
        get_vulnerability_report(org_id="abc-123-def", severity="critical")
    """
    client = create_snyk_client(api_token)
    filters = {"severity": severity} if severity else None
    result = client.get_vulnerabilities(org_id, filters)
    return json.dumps(result, indent=2)


def get_sbom(org_id: str, project_id: str,
             api_token: Optional[str] = None) -> str:
    """
    Get Software Bill of Materials (SBOM) for a project.

    This tool exports an SBOM in CycloneDX format listing all components
    and dependencies in the project.

    Args:
        org_id: The Snyk organization ID (required)
        project_id: The project ID to get SBOM for (required)
        api_token: Optional Snyk API token (defaults to SNYK_TOKEN env var)

    Returns:
        JSON string containing:
        - SBOM in CycloneDX format
        - All components and dependencies
        - Version information
        - Package URLs (PURLs)

    Example:
        get_sbom(org_id="abc-123-def", project_id="xyz-789-ghi")
    """
    client = create_snyk_client(api_token)
    result = client.get_sbom(org_id, project_id)
    return json.dumps(result, indent=2)


# ==================== Webhook Tools ====================

def list_webhooks(org_id: str,
                  api_token: Optional[str] = None) -> str:
    """
    List all webhooks configured for an organization.

    This tool shows all webhooks that have been configured to receive
    notifications about vulnerability alerts.

    Args:
        org_id: The Snyk organization ID (required)
        api_token: Optional Snyk API token (defaults to SNYK_TOKEN env var)

    Returns:
        JSON string containing:
        - List of webhooks
        - Webhook URLs and status
        - Events configured

    Example:
        list_webhooks(org_id="abc-123-def")
    """
    client = create_snyk_client(api_token)
    result = client.list_webhooks(org_id)
    return json.dumps(result, indent=2)


def create_webhook(org_id: str, url: str, secret: str,
                   api_token: Optional[str] = None) -> str:
    """
    Create a webhook for an organization.

    This tool registers a new webhook to receive notifications about
    security events in the organization.

    Args:
        org_id: The Snyk organization ID (required)
        url: The webhook URL to receive notifications (required)
        secret: A secret string for webhook signature verification (required)
        api_token: Optional Snyk API token (defaults to SNYK_TOKEN env var)

    Returns:
        JSON string containing:
        - Created webhook details
        - Webhook ID
        - Confirmation of successful creation

    Example:
        create_webhook(org_id="abc-123-def",
                      url="https://myapp.com/webhooks/snyk",
                      secret="my-secret-key")
    """
    client = create_snyk_client(api_token)
    result = client.create_webhook(org_id, url, secret)
    return json.dumps(result, indent=2)
