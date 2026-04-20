import logging

from agent.models.reveal_audit import RevealAuditContext
from agent.schemas.reveal import RevealRequest
from agent.schemas.secrets import SecretRevealResponse
from agent.services.secret_service import SecretService

logger = logging.getLogger(__name__)


class RevealService:
    def __init__(self, secret_service: SecretService) -> None:
        self._secret_service = secret_service

    def validate_request(self, request: RevealRequest) -> None:
        # Request schema-level validation is already enforced by Pydantic.
        # This method exists to keep validation/reveal flow testable and explicit.
        _ = request

    def reveal(self, request: RevealRequest) -> SecretRevealResponse:
        self.validate_request(request)
        audit_context = RevealAuditContext(
            namespace=request.namespace,
            secret_name=request.secret_name,
            requester=request.requester,
            reason=request.reason,
        )
        logger.info(
            "Processing validated secret reveal request",
            extra={
                "namespace": audit_context.namespace,
                "secret_name": audit_context.secret_name,
                "requester": audit_context.requester,
            },
        )
        data = self._secret_service.reveal_secret_data(request.namespace, request.secret_name)
        return SecretRevealResponse(
            namespace=request.namespace,
            secret_name=request.secret_name,
            data=data,
        )
