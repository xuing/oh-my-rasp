package io.ohmyrasp.replay;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import org.apache.ibatis.annotations.*;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.web.servlet.ServletRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

@SpringBootApplication
@Controller
public class ReportApplication {
  private final Reports reports;

  public ReportApplication(Reports reports) { this.reports = reports; }

  public static void main(String[] args) { SpringApplication.run(ReportApplication.class, args); }

  public record Report(int id, String title) {}

  @Mapper
  public interface Reports {
    @Insert("insert into reports(id,title) values(#{id},#{title})")
    int add(Report report);
    @Update("update reports set title=#{title} where id=#{id}")
    int update(Report report);
    @Delete("delete from reports where id=#{id}")
    int delete(int id);
    @Select("select title from reports where id=#{id}")
    String title(int id);
    @Select("select title from reports where title like concat('%', #{term}, '%') order by id")
    List<String> search(String term);
  }

  @Bean
  ServletRegistrationBean<HttpServlet> rawReportServlet() {
    // This handler reads its own input stream. Keep it outside Spring MVC's multipart resolver.
    HttpServlet servlet = new HttpServlet() {
      @Override protected void doPost(HttpServletRequest request, HttpServletResponse response)
          throws IOException, ServletException {
        if ("/daily/forward".equals(request.getPathInfo())) {
          request.getRequestDispatcher("../receipt").forward(request, response);
          return;
        }
        response.setContentType("application/octet-stream");
        if ("/receipt".equals(request.getPathInfo())) {
          response.getOutputStream().println(request.getDispatcherType().name());
        }
        request.getInputStream().transferTo(response.getOutputStream());
      }
      @Override protected void doGet(HttpServletRequest request, HttpServletResponse response)
          throws IOException, ServletException {
        if ("/daily/forward".equals(request.getPathInfo())) {
          request.getRequestDispatcher("../receipt").forward(request, response);
        } else if ("/receipt".equals(request.getPathInfo())) {
          response.getWriter().write(request.getDispatcherType().name());
        } else {
          response.sendError(HttpServletResponse.SC_NOT_FOUND);
        }
      }
    };
    return new ServletRegistrationBean<>(servlet, "/raw-reports/*");
  }

  @PostMapping("/reports") @ResponseBody
  int add(@RequestBody Report report) { return reports.add(report); }

  @PutMapping("/reports") @ResponseBody
  int update(@RequestBody Report report) { return reports.update(report); }

  @DeleteMapping("/reports/{id}") @ResponseBody
  int delete(@PathVariable("id") int id) { return reports.delete(id); }

  @GetMapping("/search") @ResponseBody
  List<String> search(@RequestParam("term") String term) { return reports.search(term); }

  @GetMapping("/reports/{id}")
  String report(@PathVariable("id") int id, Model model) {
    model.addAttribute("title", reports.title(id));
    return "report";
  }

  @PostMapping("/attachments") @ResponseBody
  Map<String, Object> upload(@RequestParam("file") MultipartFile file) throws IOException {
    return Map.of("filename", file.getOriginalFilename(), "bytes", file.getBytes().length);
  }
}
