from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_authenticated
from app.models.enums import DeviceStatus, DeviceType
from app.schemas.device import (
    DeviceClassifyRequest,
    DeviceCreateRequest,
    DeviceDetailResponse,
    DeviceListResponse,
    DeviceResponse,
    DeviceSortField,
    DeviceUpdateRequest,
    SortDirection,
)
from app.services.device_service import (
    DeviceConflictError,
    DeviceNotFoundError,
    DeviceValidationError,
    classify_device,
    create_device,
    delete_device,
    get_device_detail,
    list_devices,
    list_owners,
    to_device_response,
    update_device,
)
from app.services.discovery.oui import OuiLookup

router = APIRouter(prefix="/devices", tags=["devices"], dependencies=[Depends(require_authenticated)])

_oui_lookup = OuiLookup()


@router.get("", response_model=DeviceListResponse)
def get_devices(
    q: str | None = Query(default=None, max_length=120),
    status_filter: DeviceStatus | None = Query(default=None, alias="status"),
    is_known: bool | None = Query(default=None),
    is_trusted: bool | None = Query(default=None),
    device_type: DeviceType | None = Query(default=None),
    owner: str | None = Query(default=None, max_length=120),
    is_randomized_mac: bool | None = Query(default=None),
    is_provisional: bool | None = Query(default=None),
    sort_by: DeviceSortField = Query(default="last_seen"),
    sort_dir: SortDirection = Query(default="desc"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
) -> DeviceListResponse:
    return list_devices(
        db,
        q=q,
        status=status_filter,
        is_known=is_known,
        is_trusted=is_trusted,
        device_type=device_type,
        owner=owner,
        is_randomized_mac=is_randomized_mac,
        is_provisional=is_provisional,
        sort_by=sort_by,
        sort_dir=sort_dir,
        page=page,
        page_size=page_size,
    )


@router.get("/owners", response_model=list[str])
def get_device_owners(db: Session = Depends(get_db)) -> list[str]:
    return list_owners(db)


@router.post("", response_model=DeviceResponse, status_code=status.HTTP_201_CREATED)
def add_device(
    payload: DeviceCreateRequest,
    db: Session = Depends(get_db),
) -> DeviceResponse:
    try:
        device = create_device(db, payload, oui_lookup=_oui_lookup)
    except DeviceValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except DeviceConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return to_device_response(device)


@router.get("/{device_id}", response_model=DeviceDetailResponse)
def read_device_detail(
    device_id: int,
    db: Session = Depends(get_db),
) -> DeviceDetailResponse:
    try:
        return get_device_detail(db, device_id)
    except DeviceNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.patch("/{device_id}", response_model=DeviceResponse)
def edit_device(
    device_id: int,
    payload: DeviceUpdateRequest,
    db: Session = Depends(get_db),
) -> DeviceResponse:
    try:
        device = update_device(db, device_id, payload, oui_lookup=_oui_lookup)
    except DeviceNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except DeviceValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except DeviceConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return to_device_response(device)


@router.post("/{device_id}/classify", response_model=DeviceResponse)
def classify_existing_device(
    device_id: int,
    payload: DeviceClassifyRequest,
    db: Session = Depends(get_db),
) -> DeviceResponse:
    try:
        device = classify_device(db, device_id, payload)
    except DeviceNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except DeviceValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return to_device_response(device)


@router.delete("/{device_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_device(
    device_id: int,
    db: Session = Depends(get_db),
) -> Response:
    try:
        delete_device(db, device_id)
    except DeviceNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return Response(status_code=status.HTTP_204_NO_CONTENT)
