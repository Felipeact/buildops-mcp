import pytest
from buildops_mcp.config import Settings
from buildops_mcp.audit import AuditLogger
from buildops_mcp.specs import EndpointSpec


class FakeSecrets:
    def get(self, name):
        return {"buildops_client_id": "id", "buildops_client_secret": "sec", "buildops_tenant_id": "t1"}[name]


SPECS = [
    EndpointSpec.model_validate(x) for x in [
        {"name": "buildops_list_customers", "description": "List customers", "method": "GET",
         "path": "/customers", "pagination": {"style": "page", "items_key": "items", "page_size": 2},
         "params": [{"name": "status", "where": "query", "enum": ["active", "inactive"]}]},
        {"name": "buildops_get_job", "description": "Get job", "method": "GET", "path": "/jobs/{job_id}",
         "params": [{"name": "job_id", "where": "path", "required": True}]},
        {"name": "buildops_create_job", "description": "Create job", "method": "POST", "path": "/jobs",
         "params": [{"name": "title", "where": "body", "required": True}]},
        {"name": "buildops_delete_job", "description": "Delete job", "method": "DELETE", "path": "/jobs/{job_id}",
         "params": [{"name": "job_id", "where": "path", "required": True}]},
    ]
]


@pytest.fixture
def settings():
    return Settings(_env_file=None, enable_writes=True, enable_destructive=True,
                    upstream_rps=1000, rate_limit_burst=1000, upstream_max_retries=2)


@pytest.fixture
def audit():
    return AuditLogger()
