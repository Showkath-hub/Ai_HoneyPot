from typing import List, Any
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.api import deps
from app.models.attack import Attack

router = APIRouter()

from app import schemas

@router.get("/", response_model=List[schemas.Attack])
async def read_attacks(
    db: AsyncSession = Depends(deps.get_db),
    skip: int = 0,
    limit: int = 100,
) -> Any:
    result = await db.execute(select(Attack).order_by(Attack.timestamp.desc()).offset(skip).limit(limit))
    attacks = result.scalars().all()
    return attacks
