package org.camunda.bpm.webapp.impl.security.auth;

import java.util.List;

/** Stands for the class of Camunda's web pages. */
public record Authentications(List<String> getAuthentications) {}
