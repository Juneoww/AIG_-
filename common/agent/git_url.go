package agent

import (
	"net/url"
	"regexp"
	"strings"
)

var sourceTargetPattern = regexp.MustCompile(`(?:https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+|ssh://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+|git@[A-Za-z0-9\-._~:/]+(?:\.git)?)`)

// extractSourceTarget extracts the first HTTP(S), SSH, or git@ URL from free-form prompt text.
func extractSourceTarget(content string) string {
	match := sourceTargetPattern.FindString(content)
	if match == "" {
		return ""
	}
	return strings.TrimRight(match, ",.;:)]}\"'")
}

// isGitRepositoryTarget reports whether rawTarget points to a Git repository rather than a live MCP server URL.
func isGitRepositoryTarget(rawTarget string) bool {
	if rawTarget == "" {
		return false
	}
	lower := strings.ToLower(rawTarget)
	if strings.HasPrefix(lower, "git@") || strings.HasPrefix(lower, "ssh://") {
		return true
	}
	parsed, err := url.Parse(rawTarget)
	if err != nil {
		return strings.HasSuffix(lower, ".git")
	}
	host := strings.ToLower(parsed.Hostname())
	path := strings.ToLower(strings.TrimSuffix(parsed.Path, "/"))
	if strings.HasSuffix(path, ".git") {
		return true
	}
	for _, marker := range []string{"github.com", "gitlab", "gitee.com", "gitea", "bitbucket.org", "codeup.aliyun.com"} {
		if strings.Contains(host, marker) {
			return true
		}
	}
	return strings.HasPrefix(host, "git.")
}
