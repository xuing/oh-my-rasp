<%@ page contentType="text/html;charset=UTF-8" import="java.io.*,java.net.*,java.nio.charset.StandardCharsets,java.sql.*,java.util.concurrent.*,java.util.regex.*" %><%!
  private static final BlockingQueue<Connection> FREE = new LinkedBlockingQueue<>();
  private static final Pattern FIELD = Pattern.compile("\"(customer|mail|street|note)\":\"((?:[^\"\\\\]|\\\\.)*)\"");
  private static final Pattern ITEM = Pattern.compile("\"id\":(\\d+),\"name\":\"((?:[^\"\\\\]|\\\\.)*)\",\"price\":([\\d.]+)");

  @Override
  public void jspInit() {
    try {
      Class.forName("org.h2.Driver");
      for (int i = 0; i < 64; i++) FREE.add(DriverManager.getConnection("jdbc:h2:mem:shop;DB_CLOSE_DELAY=-1", "sa", ""));
      try (Statement statement = FREE.peek().createStatement()) {
        statement.execute("create table goods (id int primary key, name varchar, price int)");
        for (int i = 0; i < 1000; i++) statement.execute("insert into goods values (" + i + ", 'goods " + i + "', " + 3 * i + ")");
        statement.execute("create table orders (id int primary key, customer varchar, mail varchar, street varchar, note varchar)");
        statement.execute("create table items (id int, place int, goods int, name varchar, price decimal(9, 2), primary key (id, place))");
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
  if (request.getMethod().equals("POST")) {
    var fields = new java.util.HashMap<String, String>();
    String sent = new String(request.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    Matcher field = FIELD.matcher(sent);
    while (field.find()) fields.put(field.group(1), field.group(2));
    Connection database = FREE.take();
    // There is room for a thousand orders, and a new one takes the place of an old one.
    try (PreparedStatement order = database.prepareStatement("merge into orders (id, customer, mail, street, note) values (?, ?, ?, ?, ?)");
        PreparedStatement item = database.prepareStatement("merge into items (id, place, goods, name, price) values (?, ?, ?, ?, ?)")) {
      order.setInt(1, id % 1000);
      int place = 2;
      for (String name : new String[] {"customer", "mail", "street", "note"}) order.setString(place++, fields.get(name));
      order.executeUpdate();
      Matcher each = ITEM.matcher(sent);
      for (int i = 0; each.find(); i++) {
        item.setInt(1, id % 1000);
        item.setInt(2, i);
        item.setInt(3, Integer.parseInt(each.group(1)));
        item.setString(4, each.group(2));
        item.setBigDecimal(5, new java.math.BigDecimal(each.group(3)));
        item.executeUpdate();
      }
    } finally {
      FREE.add(database);
    }
    out.print("thank you, " + shown(fields.get("customer")));
    return;
  }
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
