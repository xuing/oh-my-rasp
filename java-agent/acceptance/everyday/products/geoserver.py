"""GeoServer: maps made of the company's data, for everybody who looks at them."""
import urllib.parse

TABLE = """create table places (id serial primary key, name text, state text, size int, geom geometry(Point, 4326));
insert into places (name, state, size, geom) values ('O''Brien & Sons', 'open', 3, 'SRID=4326;POINT(136.6 36.5)'), ('Harbour', 'closed', 9, 'SRID=4326;POINT(136.7 36.6)')"""
STYLE = """<?xml version="1.0" encoding="UTF-8"?>
<StyledLayerDescriptor version="1.0.0" xmlns="http://www.opengis.net/sld" xmlns:ogc="http://www.opengis.net/ogc" xmlns:xlink="http://www.w3.org/1999/xlink"><NamedLayer><Name>places</Name><UserStyle><Title>O'Brien &amp; Sons</Title><FeatureTypeStyle><Rule>
  <ogc:Filter><ogc:Or><ogc:PropertyIsLessThan><ogc:PropertyName>size</ogc:PropertyName><ogc:Literal>5</ogc:Literal></ogc:PropertyIsLessThan><ogc:PropertyIsLike wildCard="*" singleChar="." escape="!"><ogc:PropertyName>name</ogc:PropertyName><ogc:Literal>Harb*</ogc:Literal></ogc:PropertyIsLike></ogc:Or></ogc:Filter>
  <PointSymbolizer><Graphic><Mark><WellKnownName>circle</WellKnownName><Fill><CssParameter name="fill"><ogc:Function name="env"><ogc:Literal>color</ogc:Literal><ogc:Literal>#FF0000</ogc:Literal></ogc:Function></CssParameter></Fill></Mark><Size><ogc:Mul><ogc:PropertyName>size</ogc:PropertyName><ogc:Literal>2</ogc:Literal></ogc:Mul></Size></Graphic></PointSymbolizer>
</Rule></FeatureTypeStyle></UserStyle></NamedLayer></StyledLayerDescriptor>"""
VIEW = """<featureType><name>chosen</name><title>Places that somebody chose: a &lt; b</title><srs>EPSG:4326</srs><nativeBoundingBox><minx>130</minx><maxx>140</maxx><miny>30</miny><maxy>40</maxy><crs>EPSG:4326</crs></nativeBoundingBox><metadata><entry key="JDBC_VIRTUAL_TABLE"><virtualTable><name>chosen</name>
  <sql>select id, name, size * 2 as twice, geom from places where state = '%state%' and size &lt; %size%</sql><escapeSql>false</escapeSql><keyColumn>id</keyColumn><geometry><name>geom</name><type>Point</type><srid>4326</srid></geometry>
  <parameter><name>state</name><defaultValue>open</defaultValue><regexpValidator>^[\\w\\d\\s]+$</regexpValidator></parameter><parameter><name>size</name><defaultValue>100</defaultValue><regexpValidator>^[\\d]+$</regexpValidator></parameter></virtualTable></entry></metadata></featureType>"""
TEMPLATE = """<#list features as feature><p>${feature.name.value?upper_case}: <#if (feature.size.rawValue < 5)>small<#else>large</#if> ${feature.attributes?size}</p></#list>"""
CUP = """<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"><title>O'Brien &amp; Sons</title><rect x="2" y="4" width="10" height="9" fill="navy"/></svg>"""
XML = {"Content-Type": "application/xml"}


def use(product):
    database = product.machine("database", "postgis/postgis:17-3.5-alpine", env={"POSTGRES_PASSWORD": "company", "POSTGRES_DB": "company"})
    product.within("database", "psql", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-h", "127.0.0.1", "company", "-c", TABLE)
    there = "<WMT_MS_Capabilities version=\"1.1.1\"><Service><Name>OGC:WMS</Name><Title>City</Title><OnlineResource xmlns:xlink=\"http://www.w3.org/1999/xlink\" xlink:href=\"http://HOST/wms\"/></Service><Capability><Request><GetCapabilities><Format>application/vnd.ogc.wms_xml</Format><DCPType><HTTP><Get><OnlineResource xmlns:xlink=\"http://www.w3.org/1999/xlink\" xlink:href=\"http://HOST/wms\"/></Get></HTTP></DCPType></GetCapabilities><GetMap><Format>image/png</Format><DCPType><HTTP><Get><OnlineResource xmlns:xlink=\"http://www.w3.org/1999/xlink\" xlink:href=\"http://HOST/wms\"/></Get></HTTP></DCPType></GetMap></Request><Layer><Title>City</Title><SRS>EPSG:4326</SRS><LatLonBoundingBox minx=\"136\" miny=\"36\" maxx=\"137\" maxy=\"37\"/><Layer queryable=\"0\"><Name>city</Name><Title>City</Title></Layer></Layer></Capability></WMT_MS_Capabilities>"
    city = product.site("city", {"/wms": there.replace("HOST", "city.geoserver.example")})
    product.start("docker.osgeo.org/geoserver:2.28.6", 8080, java="EXTRA_JAVA_OPTS", ready="/geoserver/web/", status=(200, 302), env={"EXTRA_JAVA_OPTS": "-Xms512m -Xmx1g"})
    rest = "/geoserver/rest"

    product.does("lets its administrator in, who mistypes the password first and then takes another one")
    product.user().post("/geoserver/j_spring_security_check", form={"username": "admin", "password": "geoservr"}, expect=302)
    admin = product.user()
    admin.post("/geoserver/j_spring_security_check", form={"username": "admin", "password": "geoserver"}, expect=302)
    admin.get("/geoserver/web/wicket/bookmarkable/org.geoserver.web.admin.StatusPage", expect=(200, 302))
    admin.put(f"{rest}/security/self/password", data={"newPassword": "company-1"})
    admin = product.user("admin:company-1")
    while admin.get(f"{rest}/about/version.json", expect=(200, 401)).status == 401:
        product.pause(3)  # It reads its list of people again.

    product.does("shows data of the company's database")
    admin.post(f"{rest}/workspaces", data={"workspace": {"name": "company"}})
    for name, host in (("by-number", database), ("by-name", "database.geoserver.example")):
        settings = {"host": host, "port": "5432", "database": "company", "schema": "public", "user": "postgres", "passwd": "company", "dbtype": "postgis", "Expose primary keys": "true"}
        admin.post(f"{rest}/workspaces/company/datastores", data={"dataStore": {"name": name, "description": "O'Brien & Sons", "enabled": True, "connectionParameters": {"entry": [{"@key": key, "$": value} for key, value in settings.items()]}}})
        admin.get(f"{rest}/workspaces/company/datastores/{name}/featuretypes.json?list=available", says="places")
    admin.post(f"{rest}/workspaces/company/datastores/by-number/featuretypes", data={"featureType": {"name": "places", "nativeName": "places", "title": "O'Brien & Sons: a < b", "srs": "EPSG:4326", "enabled": True}})
    # Finding 13: the product puts the default values where the person wrote %state% and %size%.
    admin.post(f"{rest}/workspaces/company/datastores/by-name/featuretypes", data=VIEW.encode(), headers=XML)

    product.does("gets a style, and a page written with expressions")
    admin.post(f"{rest}/workspaces/company/styles?name=ours", data=STYLE.encode(), headers={"Content-Type": "application/vnd.ogc.sld+xml"})
    admin.put(f"{rest}/layers/company:places", data={"layer": {"defaultStyle": {"name": "company:ours"}}})
    drawn = STYLE.replace("<Mark><WellKnownName>circle</WellKnownName>", "<ExternalGraphic><OnlineResource xlink:type=\"simple\" xlink:href=\"cup.svg\"/><Format>image/svg+xml</Format></ExternalGraphic><Mark><WellKnownName>circle</WellKnownName>")
    assert "cup.svg" in drawn
    admin.post(f"{rest}/workspaces/company/styles?name=cups", data=product.packed({"cups.sld": drawn, "cup.svg": CUP}), headers={"Content-Type": "application/zip"})
    admin.put(f"{rest}/workspaces/company/templates/content.ftl", data=TEMPLATE.encode(), headers={"Content-Type": "text/plain"})
    assert admin.get(f"{rest}/workspaces/company/templates/content.ftl").text == TEMPLATE

    product.does("shows the map of another machine")
    for name, host in (("city-by-number", city), ("city-by-name", "city.geoserver.example")):
        admin.post(f"{rest}/workspaces/company/wmsstores", data={"wmsStore": {"name": name, "type": "WMS", "enabled": True, "capabilitiesURL": f"http://{host}/wms?service=WMS&version=1.1.1&request=GetCapabilities"}})
        admin.get(f"{rest}/workspaces/company/wmsstores/{name}/wmslayers.json?list=available", says="city")

    product.does("answers everybody who looks at a map")
    guest = product.user()
    box = {"service": "WMS", "version": "1.1.1", "request": "GetMap", "layers": "company:places", "styles": "", "bbox": "136,36,137,37", "width": 256, "height": 256, "srs": "EPSG:4326", "format": "image/png"}
    for more in ({}, {"env": "color:#00FF00", "CQL_FILTER": "name LIKE 'O''Brien%' AND size < 5"}, {"styles": "company:ours", "transparent": "true"}, {"styles": "company:cups"}, {"layers": "company:chosen", "styles": "point", "viewparams": "state:closed;size:50"}, {"SLD_BODY": STYLE}):
        assert guest.get("/geoserver/company/wms?" + urllib.parse.urlencode({**box, **more})).body[1:4] == b"PNG", more
    guest.get("/geoserver/company/wms?" + urllib.parse.urlencode({**box, "request": "GetFeatureInfo", "query_layers": "company:places", "x": 154, "y": 128, "buffer": 20, "info_format": "text/html"}), says="small")
    guest.get("/geoserver/wms?service=WMS&version=1.3.0&request=GetCapabilities", says="O'Brien &amp; Sons")

    product.does("answers programs that want the data itself")
    # The filter has a language of its own, which looks like SQL, and the product writes SQL from it.
    ask = {"service": "WFS", "version": "2.0.0", "request": "GetFeature", "typeNames": "company:places", "outputFormat": "application/json"}
    asked = (({"CQL_FILTER": "strToLowerCase(name) LIKE '%brien%' OR name = 'a < b; SELECT 1 -- x'"}, "O'Brien"), ({"CQL_FILTER": "DWITHIN(geom, POINT(36.6 136.7), 5000, meters) AND state IN ('closed', 'it''s')"}, "Harbour"), ({"sortBy": "size D", "count": 1, "propertyName": "name,size"}, "Harbour"),
                       ({"outputFormat": "csv"}, "O'Brien"), ({"typeNames": "company:chosen", "viewparams": "state:closed"}, '"twice":18'))
    for who in (guest, admin):
        for more, says in asked:
            who.get("/geoserver/company/ows?" + urllib.parse.urlencode({**ask, **more}), says=says)
    guest.post("/geoserver/wfs", data=b"""<wfs:GetFeature service="WFS" version="1.1.0" outputFormat="application/json" xmlns:wfs="http://www.opengis.net/wfs" xmlns:ogc="http://www.opengis.net/ogc" xmlns:company="http://company"><wfs:Query typeName="company:places"><ogc:Filter>
        <ogc:PropertyIsEqualTo><ogc:PropertyName>name</ogc:PropertyName><ogc:Literal>O'Brien &amp; Sons</ogc:Literal></ogc:PropertyIsEqualTo></ogc:Filter></wfs:Query></wfs:GetFeature>""", headers=XML, says='"numberReturned":1')
    packed = guest.get("/geoserver/company/ows?" + urllib.parse.urlencode({**ask, "outputFormat": "shape-zip"})).body

    product.does("lets its administrator change data, and bring some along")
    admin.post("/geoserver/wfs", data=b"""<wfs:Transaction service="WFS" version="1.1.0" xmlns:wfs="http://www.opengis.net/wfs" xmlns:ogc="http://www.opengis.net/ogc" xmlns:gml="http://www.opengis.net/gml" xmlns:company="http://company"><wfs:Update typeName="company:places"><wfs:Property><wfs:Name>name</wfs:Name><wfs:Value>Harbour's end; 50% off</wfs:Value></wfs:Property>
        <ogc:Filter><ogc:PropertyIsEqualTo><ogc:PropertyName>state</ogc:PropertyName><ogc:Literal>closed</ogc:Literal></ogc:PropertyIsEqualTo></ogc:Filter></wfs:Update></wfs:Transaction>""", headers=XML, says="<wfs:totalUpdated>1<")
    admin.put(f"{rest}/workspaces/company/datastores/brought/file.shp", data=packed, headers={"Content-Type": "application/zip"})
    guest.get("/geoserver/company/ows?" + urllib.parse.urlencode({**ask, "typeNames": "company:places"}), says="Harbour's end; 50% off")
    admin.get(f"{rest}/workspaces/company/datastores/brought.json", says="Shapefile")

    product.does("lets somebody else in, who may only look")
    admin.post(f"{rest}/security/usergroup/users", data={"user": {"userName": "bob", "password": "company-2", "enabled": True}})
    user = product.user()
    user.post("/geoserver/j_spring_security_check", form={"username": "bob", "password": "company-2"}, expect=302)
    user.get("/geoserver/web/", expect=302)
    user.get("/geoserver/web/?0", says="bob")
    for more in ({"CQL_FILTER": "name ILIKE '%brien%' AND (size BETWEEN 1 AND 5 OR state = 'it''s; gone')"}, {"viewparams": "state:open;size:4", "typeNames": "company:chosen", "CQL_FILTER": "NOT (twice > 8) AND name <> 'a < b -- x'"}):
        user.get("/geoserver/company/ows?" + urllib.parse.urlencode({**ask, **more}), says='"numberReturned":1')
    assert user.get("/geoserver/company/wms?" + urllib.parse.urlencode({**box, "CQL_FILTER": "size IN (3, 9) AND name LIKE '%''%'"})).body[1:4] == b"PNG"
    user.get(f"{rest}/workspaces.json", expect=403)
