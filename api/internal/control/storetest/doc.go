// Package storetest holds the fixtures that the tests of more than one package
// share to drive a control.Store as the edge does: signed-in actors, agent
// contexts, edits from the current revision and the audit log read whole. A
// helper that one package's tests use lives in that package's _test.go files.
package storetest
