"""Metabase: an administrator sets it up and tells it about the database of the company."""


def use(product):
    database = product.machine("database", "postgres:18-alpine", env={"POSTGRES_PASSWORD": "company"})
    product.start("metabase/metabase:v0.66.3.3", 3000, ready="/api/health")
    admin = product.user()

    product.does("is set up")
    token = admin.get("/api/session/properties").json()["setup-token"]
    admin.post("/api/setup", data={
        "token": token, "prefs": {"site_name": "Company", "site_locale": "en", "allow_tracking": False}, "database": None,
        "user": {"first_name": "Ann", "last_name": "Lee", "email": "ann@example.com", "password": "Winter-2026-ann", "site_name": "Company"}})

    product.does("lets its administrator in")
    admin = product.user()
    admin.post("/api/session", data={"username": "ann@example.com", "password": "Winter-2026-ann"})

    product.does("is told about the database of the company")
    company = admin.post("/api/database", data={
        "engine": "postgres", "name": "Company", "is_full_sync": True, "auto_run_queries": True,
        "details": {"host": database, "port": 5432, "dbname": "postgres", "user": "postgres", "password": "company", "ssl": False}}).json()["id"]

    product.does("answers a question that somebody wrote in SQL")
    # Finding 1: the product puts a comment in front of the query.
    admin.post("/api/dataset", says="completed", data={
        "database": company, "type": "native", "native": {"query": "select datname, pg_database_size(datname) as size from pg_database where datname like '%post%' order by 2 desc"}})

    product.does("keeps the question on a dashboard")
    card = admin.post("/api/card", data={
        "name": "Databases", "display": "table", "visualization_settings": {},
        "dataset_query": {"database": company, "type": "native", "native": {"query": "select count(*) from pg_stat_activity"}}}).json()["id"]
    admin.post(f"/api/card/{card}/query", says="completed", data={})
    admin.post("/api/dashboard", data={"name": "Daily"})
