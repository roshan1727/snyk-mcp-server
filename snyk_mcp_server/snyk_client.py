"""Snyk API Client for MCP Server"""

import os
import requests
from typing import Dict, Any, Optional


class SnykClient:
    """Client for interacting with Snyk REST API v1"""

    BASE_URL = "https://api.snyk.io/v1"

    def __init__(self, api_token: Optional[str] = None,
                 oauth_token_url: Optional[str] = None,
                 client_id: Optional[str] = None,
                 client_secret: Optional[str] = None):
        """
        Initialize Snyk API client.

        Args:
            api_token: Snyk API token. Falls back to SNYK_TOKEN env var.
            oauth_token_url: OAuth2.0 token URL (for SAP BTP auth)
            client_id: OAuth2.0 client ID
            client_secret: OAuth2.0 client secret

        For OAuth2.0 authentication:
            - Set OAUTH_TOKEN_URL, OAUTH_CLIENT_ID, OAUTH_CLIENT_SECRET env vars
            - Or pass them as parameters
        """
        # Handle OAuth2.0 authentication
        self.oauth_token_url = oauth_token_url or os.getenv("OAUTH_TOKEN_URL")
        self.client_id = client_id or os.getenv("OAUTH_CLIENT_ID")
        self.client_secret = client_secret or os.getenv("OAUTH_CLIENT_SECRET")

        if self.oauth_token_url and self.client_id and self.client_secret:
            # Use OAuth2.0 to get access token
            self.api_token = self._get_oauth_token()
        else:
            # Use direct API token
            self.api_token = api_token or os.getenv("SNYK_TOKEN")

        if not self.api_token:
            raise ValueError("Snyk API token is required. Set SNYK_TOKEN env var or OAuth2.0 credentials.")

        self.headers = {
            "Authorization": f"token {self.api_token}",
            "Content-Type": "application/json",
            "Accept": "application/json"
        }

    def _get_oauth_token(self) -> str:
        """
        Get access token using OAuth2.0 client credentials flow.

        Returns:
            Access token string
        """
        response = requests.post(
            self.oauth_token_url,
            data={
                "grant_type": "client_credentials",
                "client_id": self.client_id,
                "client_secret": self.client_secret
            },
            headers={"Content-Type": "application/x-www-form-urlencoded"}
        )
        response.raise_for_status()
        return response.json()["access_token"]

    def _request(self, method: str, endpoint: str, **kwargs) -> Dict[str, Any]:
        """Make HTTP request to Snyk API."""
        url = f"{self.BASE_URL}/{endpoint.lstrip('/')}"
        response = requests.request(method, url, headers=self.headers, **kwargs)
        response.raise_for_status()
        return response.json() if response.content else {}

    # ==================== Projects ====================

    def list_projects(self, org_id: str, filters: Optional[Dict] = None) -> Dict[str, Any]:
        """
        List all projects in an organization.

        Args:
            org_id: Snyk organization ID
            filters: Optional filters (e.g., {"name": "my-app"})

        Returns:
            Dictionary containing list of projects
        """
        params = filters or {}
        return self._request("GET", f"/org/{org_id}/projects", params=params)

    def get_project(self, org_id: str, project_id: str) -> Dict[str, Any]:
        """
        Get details of a specific project.
        Args:
            org_id: Snyk organization ID
            project_id: Project ID
        Returns:
            Dictionary containing project details
        """
        return self._request("GET", f"/org/{org_id}/projects/{project_id}")

    def delete_project(self, org_id: str, project_id: str) -> Dict[str, Any]:
        """
        Delete a project from Snyk.
        Args:
            org_id: Snyk organization ID
            project_id: Project ID to delete
        Returns:
            Empty dict on success
        """
        return self._request("DELETE", f"/org/{org_id}/projects/{project_id}")

    # ==================== Issues ====================

    def get_project_issues(self, org_id: str, project_id: str,
                           filters: Optional[Dict] = None) -> Dict[str, Any]:
        """
        Get issues for a specific project.
        Args:
            org_id: Snyk organization ID
            project_id: Project ID
            filters: Optional filters (e.g., {"type": "vuln"})
        Returns:
            Dictionary containing issues
        """
        params = filters or {}
        return self._request("GET", f"/org/{org_id}/projects/{project_id}/issues", params=params)

    def get_issue_details(self, org_id: str, issue_id: str) -> Dict[str, Any]:
        """
        Get details of a specific issue/vulnerability.
        Args:
            org_id: Snyk organization ID
            issue_id: Issue ID (e.g., "SNYK-XXXX-12345")
        Returns:
            Dictionary containing issue details
        """
        return self._request("GET", f"/org/{org_id}/issues/{issue_id}")

    # ==================== Dependencies ====================

    def get_dependencies(self, org_id: str, project_id: str) -> Dict[str, Any]:
        """
        Get dependencies for a project.
        Args:
            org_id: Snyk organization ID
            project_id: Project ID
        Returns:
            Dictionary containing dependencies
        """
        return self._request("GET", f"/org/{org_id}/projects/{project_id}/dependencies")

    # ==================== Test/Container/Code ====================

    def test_npm(self, org_id: str, package_name: str, package_version: str = None) -> Dict[str, Any]:
        """
        Test an npm package for vulnerabilities.
        Args:
            org_id: Snyk organization ID
            package_name: NPM package name
            package_version: Optional package version
        Returns:
            Dictionary containing vulnerability results
        """
        endpoint = f"/test/npm/{package_name}"
        if package_version:
            endpoint += f"/{package_version}"
        return self._request("GET", endpoint, params={"org": org_id})

    def test_pypi(self, org_id: str, package_name: str, package_version: str = None) -> Dict[str, Any]:
        """
        Test a PyPI package for vulnerabilities.
        Args:
            org_id: Snyk organization ID
            package_name: PyPI package name
            package_version: Optional package version
        Returns:
            Dictionary containing vulnerability results
        """
        endpoint = f"/test/pypi/{package_name}"
        if package_version:
            endpoint += f"/{package_version}"
        return self._request("GET", endpoint, params={"org": org_id})

    def test_maven(self, org_id: str, group_id: str, artifact_id: str,
                   version: str = None) -> Dict[str, Any]:
        """
        Test a Maven package for vulnerabilities.
        Args:
            org_id: Snyk organization ID
            group_id: Maven group ID
            artifact_id: Maven artifact ID
            version: Optional version
        Returns:
            Dictionary containing vulnerability results
        """
        endpoint = f"/test/maven/{group_id}/{artifact_id}"
        if version:
            endpoint += f"/{version}"
        return self._request("GET", endpoint, params={"org": org_id})

    def test_container(self, org_id: str, image_name: str, tag: str = None) -> Dict[str, Any]:
        """
        Test a container image for vulnerabilities.
        Args:
            org_id: Snyk organization ID
            image_name: Container image name
            tag: Optional image tag
        Returns:
            Dictionary containing vulnerability results
        """
        endpoint = f"/test/container/{image_name}"
        if tag:
            endpoint += f"/{tag}"
        return self._request("GET", endpoint, params={"org": org_id})

    def test_terraform(self, org_id: str, file_content: str) -> Dict[str, Any]:
        """
        Test Terraform code for security issues.
        Args:
            org_id: Snyk organization ID
            file_content: Terraform file content (IaC)
        Returns:
            Dictionary containing security issues
        """
        return self._request("POST", f"/test/iac/terraform", json={
            "content": file_content,
            "org": org_id
        })

    def test_kubernetes(self, org_id: str, file_content: str) -> Dict[str, Any]:
        """
        Test Kubernetes configuration for security issues.
        Args:
            org_id: Snyk organization ID
            file_content: Kubernetes manifest content (IaC)
        Returns:
            Dictionary containing security issues
        """
        return self._request("POST", f"/test/iac/kubernetes", json={
            "content": file_content,
            "org": org_id
        })

    def test_cloud_config(self, org_id: str, file_content: str,
                         config_type: str = "terraform") -> Dict[str, Any]:
        """
        Test cloud configuration files for security issues.
        Args:
            org_id: Snyk organization ID
            file_content: Cloud config file content
            config_type: Type of config (terraform, kubernetes, cloudformation, arm)
        Returns:
            Dictionary containing security issues
        """
        return self._request("POST", f"/test/iac/{config_type}", json={
            "content": file_content,
            "org": org_id
        })

    # ==================== Monitor ====================

    def monitor_project(self, org_id: str, project_id: str) -> Dict[str, Any]:
        """
        Capture current dependency state and monitor for new vulnerabilities.
        Args:
            org_id: Snyk organization ID
            project_id: Project ID to monitor
        Returns:
            Dictionary containing monitor results
        """
        return self._request("POST", f"/org/{org_id}/projects/{project_id}/monitor")

    def monitor_npm(self, org_id: str, package_json: Dict) -> Dict[str, Any]:
        """
        Monitor an npm package for vulnerabilities.
        Args:
            org_id: Snyk organization ID
            package_json: Package.json content as dict
        Returns:
            Dictionary containing monitor results
        """
        return self._request("POST", f"/monitor/npm", json={
            "package": package_json,
            "org": org_id
        })

    # ==================== Organizations ====================

    def list_orgs(self) -> Dict[str, Any]:
        """
        List all organizations the user has access to.
        Returns:
            Dictionary containing list of organizations
        """
        return self._request("GET", "/orgs")

    def get_org(self, org_id: str) -> Dict[str, Any]:
        """
        Get details of a specific organization.

        Args:
            org_id: Snyk organization ID

        Returns:
            Dictionary containing organization details
        """
        return self._request("GET", f"/org/{org_id}")

    # ==================== Targets ====================

    def list_targets(self, org_id: str, filters: Optional[Dict] = None) -> Dict[str, Any]:
        """
        List all targets (repos/projects) in an organization.

        Args:
            org_id: Snyk organization ID
            filters: Optional filters

        Returns:
            Dictionary containing list of targets
        """
        params = filters or {}
        return self._request("GET", f"/org/{org_id}/targets", params=params)

    # ==================== Reporting ====================

    def get_vulnerabilities(self, org_id: str, filters: Optional[Dict] = None) -> Dict[str, Any]:
        """
        Get vulnerability report for an organization.

        Args:
            org_id: Snyk organization ID
            filters: Optional filters (e.g., {"severity": "critical"})

        Returns:
            Dictionary containing vulnerability report
        """
        params = filters or {}
        params["org"] = org_id
        return self._request("GET", "/vulnerabilities", params=params)

    def get_sbom(self, org_id: str, project_id: str) -> Dict[str, Any]:
        """
        Get SBOM (Software Bill of Materials) for a project.

        Args:
            org_id: Snyk organization ID
            project_id: Project ID

        Returns:
            Dictionary containing SBOM in CycloneDX format
        """
        return self._request("GET", f"/org/{org_id}/projects/{project_id}/sbom")

    # ==================== Webhooks ====================

    def list_webhooks(self, org_id: str) -> Dict[str, Any]:
        """
        List webhooks for an organization.

        Args:
            org_id: Snyk organization ID

        Returns:
            Dictionary containing list of webhooks
        """
        return self._request("GET", f"/org/{org_id}/webhooks")

    def create_webhook(self, org_id: str, url: str, secret: str) -> Dict[str, Any]:
        """
        Create a webhook for an organization.

        Args:
            org_id: Snyk organization ID
            url: Webhook URL
            secret: Webhook secret for verification

        Returns:
            Dictionary containing created webhook details
        """
        return self._request("POST", f"/org/{org_id}/webhooks", json={
            "url": url,
            "secret": secret
        })
