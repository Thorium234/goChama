package organization

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
)

type roleOutput struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (h *Handler) ListRoles(c *gin.Context) {
	actor, ok := currentAccount(c)
	if !ok {
		return
	}
	chamaID, ok := pathUUID(c, "chama_id")
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	if _, err := authorizedChama(ctx, h.pool, actor, chamaID, false); err != nil {
		respondError(c, err)
		return
	}
	rows, err := h.pool.Query(ctx, `SELECT id::text, name FROM roles
		WHERE name <> 'PLATFORM_ADMIN' ORDER BY name`)
	if err != nil {
		respondError(c, err)
		return
	}
	defer rows.Close()
	results := make([]roleOutput, 0)
	for rows.Next() {
		var role roleOutput
		if err := rows.Scan(&role.ID, &role.Name); err != nil {
			respondError(c, err)
			return
		}
		results = append(results, role)
	}
	if err := rows.Err(); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, results)
}

func (h *Handler) AssignRole(c *gin.Context) {
	h.changeRole(c, true)
}

func (h *Handler) RemoveRole(c *gin.Context) {
	h.changeRole(c, false)
}

func (h *Handler) changeRole(c *gin.Context, assign bool) {
	actor, ok := currentAccount(c)
	if !ok {
		return
	}
	chamaID, ok := pathUUID(c, "chama_id")
	if !ok {
		return
	}
	membershipID, ok := pathUUID(c, "membership_id")
	if !ok {
		return
	}
	roleName := c.Param("role_name")
	if assign {
		var body struct {
			Role string `json:"role"`
		}
		if err := c.ShouldBindJSON(&body); err != nil || !validRole(body.Role) {
			c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "role must be a valid role name"})
			return
		}
		roleName = body.Role
	} else if !validRole(roleName) {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid role_name"})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		respondError(c, err)
		return
	}
	defer tx.Rollback(ctx)
	access, err := authorizedChama(ctx, tx, actor, chamaID, true)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := requireRole(access, "CHAIRPERSON"); err != nil {
		respondError(c, err)
		return
	}
	if err := targetMembership(ctx, tx, chamaID, membershipID); err != nil {
		respondError(c, err)
		return
	}
	if roleName == "PLATFORM_ADMIN" {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "PLATFORM_ADMIN is a global grant and cannot be assigned inside a Chama"})
		return
	}
	if roleName == "MEMBER" {
		if assign {
			c.JSON(http.StatusBadRequest, gin.H{"detail": "The MEMBER role is assigned automatically and cannot be assigned manually"})
		} else {
			c.JSON(http.StatusBadRequest, gin.H{"detail": "The MEMBER role is assigned automatically and cannot be removed"})
		}
		return
	}
	if roleName != "CHAIRPERSON" && roleName != "TREASURER" && roleName != "SECRETARY" {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "Role not found"})
		return
	}
	if assign {
		var hasLeadership bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(
			SELECT 1 FROM membership_roles mr JOIN roles r ON r.id = mr.role_id
			WHERE mr.membership_id = $1 AND r.name IN ('CHAIRPERSON', 'TREASURER', 'SECRETARY'))`,
			membershipID).Scan(&hasLeadership)
		if err != nil {
			respondError(c, err)
			return
		}
		var otherChairperson bool
		if roleName == "CHAIRPERSON" {
			err = tx.QueryRow(ctx, `SELECT EXISTS(
				SELECT 1 FROM memberships m
				JOIN membership_roles mr ON mr.membership_id = m.id
				JOIN roles r ON r.id = mr.role_id
				WHERE m.chama_id = $1 AND m.id <> $2 AND r.name = 'CHAIRPERSON')`,
				chamaID, membershipID).Scan(&otherChairperson)
			if err != nil {
				respondError(c, err)
				return
			}
		}
		if err := validateRoleAssignment(roleName, hasLeadership, otherChairperson); err != nil {
			respondError(c, err)
			return
		}
		if err := addRole(ctx, tx, membershipID, roleName); err != nil {
			if isUniqueViolation(err) {
				c.JSON(http.StatusConflict, gin.H{"detail": "Role is already assigned to this membership"})
			} else {
				respondError(c, err)
			}
			return
		}
	} else {
		var roleID string
		err := tx.QueryRow(ctx, `SELECT id::text FROM roles WHERE name = $1`, roleName).Scan(&roleID)
		if errors.Is(err, pgx.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"detail": "Role not found"})
			return
		}
		if err != nil {
			respondError(c, err)
			return
		}
		tag, err := tx.Exec(ctx, `DELETE FROM membership_roles WHERE membership_id = $1 AND role_id = $2`,
			membershipID, roleID)
		if err != nil {
			respondError(c, err)
			return
		}
		if tag.RowsAffected() == 0 {
			c.JSON(http.StatusBadRequest, gin.H{"detail": "This membership does not hold the requested role"})
			return
		}
	}
	action := "role.assign"
	status := http.StatusCreated
	if !assign {
		action = "role.remove"
		status = http.StatusOK
	}
	if err := recordAudit(ctx, tx, c, &actor.ID, &chamaID, action, "membership", &membershipID,
		map[string]string{"role": roleName}, true); err != nil {
		respondError(c, err)
		return
	}
	result, err := loadMembership(ctx, tx, chamaID, membershipID)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		if isUniqueViolation(err) {
			c.JSON(http.StatusConflict, gin.H{"detail": "Role is already assigned to this membership"})
		} else {
			respondError(c, err)
		}
		return
	}
	c.JSON(status, result)
}

func validateRoleAssignment(roleName string, hasLeadership, otherChairperson bool) error {
	if hasLeadership {
		return &apiError{status: http.StatusBadRequest, detail: "This membership already holds a leadership role"}
	}
	if roleName == "CHAIRPERSON" && otherChairperson {
		return &apiError{status: http.StatusBadRequest, detail: "This Chama already has a chairperson"}
	}
	return nil
}

func validRole(role string) bool {
	switch role {
	case "CHAIRPERSON", "TREASURER", "SECRETARY", "MEMBER", "PLATFORM_ADMIN":
		return true
	default:
		return false
	}
}
