package ai.pentix.thx;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class ThxApplication {
    public static void main(String[] args) {
        SpringApplication.run(ThxApplication.class, args);
    }
}
