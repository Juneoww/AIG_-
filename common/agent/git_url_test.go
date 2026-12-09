package agent

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestExtractSourceTarget(t *testing.T) {
	assert.Equal(t, "https://gitlab.internal.local/team/mcp-server.git", extractSourceTarget("帮我扫描 https://gitlab.internal.local/team/mcp-server.git，谢谢"))
	assert.Equal(t, "http://10.0.0.5:3000/sse", extractSourceTarget("检测 http://10.0.0.5:3000/sse"))
	assert.Equal(t, "git@git.company.com:sec/my-skill.git", extractSourceTarget("请扫描 git@git.company.com:sec/my-skill.git"))
	assert.Equal(t, "", extractSourceTarget("hello world without url"))
}

func TestIsGitRepositoryTarget(t *testing.T) {
	assert.True(t, isGitRepositoryTarget("https://github.com/org/repo"))
	assert.True(t, isGitRepositoryTarget("http://gitlab.corp.local/ai/skill"))
	assert.True(t, isGitRepositoryTarget("https://git.corp.local/ai/mcp-server"))
	assert.True(t, isGitRepositoryTarget("http://192.168.1.10:8080/org/mcp.git"))
	assert.True(t, isGitRepositoryTarget("git@git.company.com:sec/my-skill.git"))
	assert.True(t, isGitRepositoryTarget("ssh://git@10.0.0.2/repo"))

	assert.False(t, isGitRepositoryTarget("http://10.0.0.5:3000/sse"))
	assert.False(t, isGitRepositoryTarget("https://mcp.internal.local/mcp"))
	assert.False(t, isGitRepositoryTarget(""))
}
