from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.api.deps import require_authenticated
from app.models.enums import DiscoveryMethod
from app.schemas.discovery import NetworkCapabilitiesResponse, NetworkInfoResponse
from app.services.discovery.base import NetworkDetectionError
from app.services.discovery.engine import DiscoveryEngine

router = APIRouter(prefix="/network", tags=["network"], dependencies=[Depends(require_authenticated)])


@router.get("/info", response_model=NetworkInfoResponse)
async def get_network_info(request: Request) -> NetworkInfoResponse:
    engine: DiscoveryEngine = request.app.state.discovery_engine
    try:
        info, capabilities = await engine.detect_network()
    except NetworkDetectionError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc

    return NetworkInfoResponse(
        interface_name=info.interface_name,
        local_ip=info.local_ip,
        netmask=info.netmask,
        subnet=info.subnet,
        gateway=info.gateway,
        local_mac=info.local_mac,
        ssid=info.ssid,
        ssid_status=info.ssid_status,
        is_wifi=info.is_wifi,
        capabilities=NetworkCapabilitiesResponse(
            bpf_available=capabilities.bpf_available,
            bpf_detail=capabilities.bpf_detail,
            preferred_method=DiscoveryMethod(capabilities.preferred_method),
            warnings=capabilities.warnings,
        ),
    )
