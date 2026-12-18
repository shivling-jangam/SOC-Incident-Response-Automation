from app.adapters import aws_cloudtrail, linux_auth, manual, network, phishing, windows_security
from app.adapters.base import AdapterError
from app.models.enums import AlertSource

ADAPTERS = {
    AlertSource.LINUX_AUTH: linux_auth.parse,
    AlertSource.WINDOWS_SECURITY: windows_security.parse,
    AlertSource.PHISHING: phishing.parse,
    AlertSource.AWS_CLOUDTRAIL: aws_cloudtrail.parse,
    AlertSource.NETWORK: network.parse,
    AlertSource.MANUAL: manual.parse,
}


def normalize(source, payload):
    """Pick the adapter for this source and normalize the raw alert."""
    if not isinstance(payload, dict):
        raise AdapterError("alert payload must be a JSON object")
    return ADAPTERS[AlertSource(source)](payload)
