package io.ohmyrasp.agent.process;

import io.ohmyrasp.agent.rules.product.rocketmq.RocketMqFilterServer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.List;
import org.junit.jupiter.api.Test;

class ConfiguredProcessLauncherTest {
  @Test
  void requiresTheLauncherToBeTheDirectCallerOfTheProcessApi() {
    var start = "java.lang.ProcessBuilder";
    var exec = "java.lang.Runtime";
    var launcher = "org.apache.rocketmq.broker.filtersrv.FilterServerUtil";
    var owner = "org.apache.rocketmq.broker.filtersrv.FilterServerManager";
    var worker = "app.ExportJob";
    assertEquals(owner, RocketMqFilterServer.directOwner(List.of(start, exec, exec, launcher, owner)));
    assertNull(RocketMqFilterServer.directOwner(List.of(start, worker, launcher, owner)));
    assertEquals(owner, RocketMqFilterServer.directOwner(List.of(exec, owner)));
    assertNull(RocketMqFilterServer.directOwner(List.of(exec, launcher, worker)));
    assertNull(RocketMqFilterServer.directOwner(List.of(exec, launcher, worker, owner)));
    assertNull(RocketMqFilterServer.directOwner(List.of(worker, launcher, owner)));
    assertNull(RocketMqFilterServer.directOwner(List.of(start)));
    assertEquals(owner, RocketMqFilterServer.directOwner(List.of(start, launcher, owner)));
    assertNull(RocketMqFilterServer.directOwner(List.of(start, launcher + "Metrics", owner)));
  }
}
