<%@ page contentType="text/html;charset=UTF-8" import="java.io.*,java.net.*,java.nio.charset.StandardCharsets,java.sql.*,java.util.concurrent.*" %><%!
  private static final BlockingQueue<Connection> FREE = new LinkedBlockingQueue<>();

  @Override
  public void jspInit() {
    try {
      Class.forName("org.h2.Driver");
      for (int i = 0; i < 64; i++) FREE.add(DriverManager.getConnection("jdbc:h2:mem:shop;DB_CLOSE_DELAY=-1", "sa", ""));
      try (Statement statement = FREE.peek().createStatement()) {
        statement.execute("create table goods (id int primary key, name varchar, price int)");
        for (int i = 0; i < 1000; i++) statement.execute("insert into goods values (" + i + ", 'goods " + i + "', " + 3 * i + ")");
      }
    } catch (ClassNotFoundException | SQLException broken) {
      throw new IllegalStateException(broken);
    }
  }

  private static String shown(String text) {
    return text == null ? "" : text.replace("&", "&amp;").replace("<", "&lt;").replace("\"", "&quot;");
  }
%><%
  String last = request.getPathInfo().substring(request.getPathInfo().lastIndexOf('/') + 1);
  int id = last.isEmpty() ? 0 : Integer.parseInt(last);
  String sought = request.getParameter("q");
  String name = "";
  int found = 0;
  Connection database = FREE.take();
  try (PreparedStatement one = database.prepareStatement("select name, price from goods where id = ?");
      PreparedStatement all = database.prepareStatement("select count(*) from goods where name like ? and price > ?")) {
    one.setInt(1, id % 1000);
    try (ResultSet goods = one.executeQuery()) { while (goods.next()) name = goods.getString(1); }
    all.setString(1, "%" + sought + "%");
    all.setInt(2, id % 50);
    try (ResultSet count = all.executeQuery()) { while (count.next()) found = count.getInt(1); }
  } finally {
    FREE.add(database);
  }
  String stock;
  try (InputStream answer = new URL(System.getenv("STOCK") + "/api/v1/goods/" + id + "/stock?shop=17").openStream()) {
    stock = new String(answer.readAllBytes(), StandardCharsets.UTF_8);
  }
%><!DOCTYPE html>
<html><head><title><%= shown(name) %></title></head>
<body><h1><%= shown(name) %></h1><p><%= stock %></p><p><%= found %> found for "<%= shown(sought) %>".</p></body></html>
