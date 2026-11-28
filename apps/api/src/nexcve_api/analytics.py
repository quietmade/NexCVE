from datetime import datetime
from typing import Any, Literal

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from nexcve_api.db.base import (
    AffectedProduct,
    CvssMetric,
    CweClassification,
    EpssObservation,
    KevRecord,
    Product,
    Vendor,
    Vulnerability,
)


class AnalyticsService:
    def __init__(self, session: Session):
        self.session = session

    def _base(
        self, *, published_from: datetime | None = None, published_to: datetime | None = None
    ):
        query = select(Vulnerability)
        if published_from:
            query = query.where(Vulnerability.published_at >= published_from)
        if published_to:
            query = query.where(Vulnerability.published_at <= published_to)
        return query

    def overview(self, **filters: Any) -> dict[str, Any]:
        base = self._base(
            **{key: value for key, value in filters.items() if key.startswith("published_")}
        )
        population = base.subquery()
        total = self.session.scalar(select(func.count()).select_from(population)) or 0
        severity = self._severity_counts(base)
        kev = (
            self.session.scalar(
                select(func.count(func.distinct(KevRecord.vulnerability_id))).join(
                    population, KevRecord.vulnerability_id == population.c.id
                )
            )
            or 0
        )
        epss = (
            self.session.scalar(
                select(func.count(func.distinct(EpssObservation.vulnerability_id))).join(
                    population, EpssObservation.vulnerability_id == population.c.id
                )
            )
            or 0
        )
        recent = (
            self.session.scalar(
                select(func.count())
                .select_from(population)
                .where(population.c.published_at.is_not(None))
            )
            or 0
        )
        return {
            "total_indexed": total,
            "critical": severity.get("CRITICAL", 0),
            "high": severity.get("HIGH", 0),
            "kev_listed": kev,
            "with_epss": epss,
            "published_with_dates": recent,
            "severity_methodology": (
                "Distinct CVEs grouped by their highest available CVSS severity."
            ),
        }

    def _severity_counts(self, base) -> dict[str, int]:
        population = base.subquery()
        rank = case(
            (func.upper(CvssMetric.severity) == "CRITICAL", 5),
            (func.upper(CvssMetric.severity) == "HIGH", 4),
            (func.upper(CvssMetric.severity) == "MEDIUM", 3),
            (func.upper(CvssMetric.severity) == "LOW", 2),
            (func.upper(CvssMetric.severity) == "NONE", 1),
            else_=0,
        )
        highest = (
            select(CvssMetric.vulnerability_id, func.max(rank).label("severity_rank"))
            .join(population, CvssMetric.vulnerability_id == population.c.id)
            .group_by(CvssMetric.vulnerability_id)
            .subquery()
        )
        rows = self.session.execute(
            select(highest.c.severity_rank, func.count()).group_by(highest.c.severity_rank)
        ).all()
        labels = {5: "CRITICAL", 4: "HIGH", 3: "MEDIUM", 2: "LOW", 1: "NONE", 0: "UNRATED"}
        result = {labels[int(key)]: int(value) for key, value in rows}
        return result

    def trends(
        self,
        field: Literal["published_at", "modified_at"],
        interval: Literal["day", "week", "month"],
        start: datetime | None = None,
        end: datetime | None = None,
    ) -> list[dict[str, Any]]:
        column = getattr(Vulnerability, field)
        query = select(column, func.count()).where(column.is_not(None))
        if start:
            query = query.where(column >= start)
        if end:
            query = query.where(column <= end)
        dialect = self.session.bind.dialect.name if self.session.bind else "postgresql"
        if dialect == "sqlite":
            format_value = {"day": "%Y-%m-%d", "week": "%Y-%W", "month": "%Y-%m"}[interval]
            bucket = func.strftime(format_value, column)
        else:
            bucket = func.date_trunc(interval, column)
        trend_query = select(bucket.label("bucket"), func.count()).where(column.is_not(None))
        if start:
            trend_query = trend_query.where(column >= start)
        if end:
            trend_query = trend_query.where(column <= end)
        rows = self.session.execute(trend_query.group_by(bucket).order_by(bucket.asc())).all()
        return [{"period": str(bucket), "count": int(count)} for bucket, count in rows]

    def ranking(
        self, kind: Literal["cwe", "vendor", "product"], limit: int = 10
    ) -> list[dict[str, Any]]:
        limit = min(max(limit, 1), 50)
        if kind == "cwe":
            label, table = CweClassification.cwe_id, CweClassification
            query = select(label, func.count(func.distinct(table.vulnerability_id))).group_by(label)
        else:
            if kind == "vendor":
                label = Vendor.canonical_name
                query = (
                    select(label, func.count(func.distinct(AffectedProduct.vulnerability_id)))
                    .join(Product, Product.vendor_id == Vendor.id)
                    .join(AffectedProduct, AffectedProduct.product_id == Product.id)
                    .group_by(label)
                )
            else:
                label = Product.canonical_name
                query = (
                    select(label, func.count(func.distinct(AffectedProduct.vulnerability_id)))
                    .join(AffectedProduct, AffectedProduct.product_id == Product.id)
                    .group_by(label)
                )
        return [
            {"name": str(name), "count": int(count)}
            for name, count in self.session.execute(
                query.order_by(func.count().desc(), label.asc()).limit(limit)
            ).all()
        ]

    def kev(self) -> dict[str, Any]:
        total = (
            self.session.scalar(select(func.count(func.distinct(KevRecord.vulnerability_id)))) or 0
        )
        ransomware = (
            self.session.scalar(
                select(func.count(func.distinct(KevRecord.vulnerability_id))).where(
                    func.lower(KevRecord.known_ransomware_campaign_use) == "known"
                )
            )
            or 0
        )
        rows = self.session.execute(
            select(
                func.date(KevRecord.date_added),
                func.count(func.distinct(KevRecord.vulnerability_id)),
            )
            .where(KevRecord.date_added.is_not(None))
            .group_by(func.date(KevRecord.date_added))
            .order_by(func.date(KevRecord.date_added))
        ).all()
        return {
            "total": total,
            "ransomware_associated": ransomware,
            "additions": [{"date": str(date), "count": int(count)} for date, count in rows],
        }

    def epss(self) -> dict[str, Any]:
        rows = self.session.execute(
            select(EpssObservation.score_at, func.avg(EpssObservation.score), func.count())
            .group_by(EpssObservation.score_at)
            .order_by(EpssObservation.score_at)
        ).all()
        distribution = self.session.execute(
            select(
                case(
                    (EpssObservation.score < 0.1, "0-10%"),
                    (EpssObservation.score < 0.25, "10-25%"),
                    (EpssObservation.score < 0.5, "25-50%"),
                    (EpssObservation.score < 0.75, "50-75%"),
                    else_="75-100%",
                ),
                func.count(func.distinct(EpssObservation.vulnerability_id)),
            ).group_by("1")
        ).all()
        return {
            "observations": [
                {"date": value.isoformat(), "average_score": float(score), "count": int(count)}
                for value, score, count in rows
            ],
            "distribution": [
                {"bucket": str(bucket), "count": int(count)} for bucket, count in distribution
            ],
        }
