package httpapi

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Thorium234/goChama/internal/analytics"
	"github.com/Thorium234/goChama/internal/auditapi"
	"github.com/Thorium234/goChama/internal/auth"
	"github.com/Thorium234/goChama/internal/config"
	"github.com/Thorium234/goChama/internal/finance"
	"github.com/Thorium234/goChama/internal/organization"
	"github.com/Thorium234/goChama/internal/paymentconnection"
	"github.com/Thorium234/goChama/internal/platform"
)

func New(cfg config.Config, pool *pgxpool.Pool, logger *slog.Logger) http.Handler {
	if !cfg.Debug {
		gin.SetMode(gin.ReleaseMode)
	}
	router := gin.New()
	if err := router.SetTrustedProxies(nil); err != nil {
		panic("disable unconfigured trusted proxies: " + err.Error())
	}
	router.Use(RequestID(), StructuredLogger(logger), SecurityHeaders(!cfg.Debug), LimitRequestBody(1<<20), gin.Recovery())
	router.MaxMultipartMemory = 1 << 20

	router.GET("/", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"service": "ChamaCore", "version": "1.0.0"})
	})
	router.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})
	router.GET("/ready", func(c *gin.Context) {
		ctx, cancel := DBContext(c)
		defer cancel()
		if err := pool.Ping(ctx); err != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"status": "not_ready"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"status": "ready"})
	})

	authHandler := auth.NewHandler(pool, cfg)
	apiPrefix := strings.Trim(strings.TrimSpace(cfg.APIV1Prefix), "/")
	if apiPrefix == "" {
		apiPrefix = "api/v1"
	}
	apiPrefix = "/" + apiPrefix
	v1 := router.Group(apiPrefix)
	authRoutes := v1.Group("/auth")
	authRoutes.POST("/token", authHandler.Login)
	authRoutes.POST("/refresh", authHandler.Refresh)
	authRoutes.POST("/logout", authHandler.Logout)
	authRoutes.POST("/register", authHandler.Register)
	authRoutes.GET("/me", authHandler.RequireUser(true), authHandler.Me)
	authRoutes.POST("/change-password", authHandler.RequireUser(true), authHandler.ChangePassword)
	authRoutes.POST("/me/member-link", authHandler.RequireUser(false), authHandler.LinkMember)
	authRoutes.POST("/delete-account", authHandler.RequireUser(false), authHandler.DeleteAccount)

	organizationHandler := organization.NewHandler(pool)
	financeHandler := finance.NewHandler(pool, cfg.ShareUnitPrice)
	auditHandler := auditapi.NewHandler(pool)
	analyticsHandler := analytics.NewHandler(pool)
	paymentConnectionHandler := paymentconnection.NewHandler(pool, cfg)
	platformHandler := platform.NewHandler(pool)
	chamaRoutes := v1.Group("/chamas")
	chamaRoutes.Use(authHandler.RequireUser(false))
	chamaRoutes.POST("", organizationHandler.CreateChama)
	chamaRoutes.GET("", authHandler.ListChamas)
	chamaRoutes.GET("/:chama_id", authHandler.GetChama)
	chamaRoutes.PATCH("/:chama_id", organizationHandler.UpdateChama)
	chamaRoutes.POST("/:chama_id/memberships", organizationHandler.CreateMembership)
	chamaRoutes.GET("/:chama_id/memberships", organizationHandler.ListMemberships)
	chamaRoutes.PATCH("/:chama_id/memberships/:membership_id/status", organizationHandler.UpdateMembershipStatus)
	chamaRoutes.GET("/:chama_id/roles", organizationHandler.ListRoles)
	chamaRoutes.POST("/:chama_id/memberships/:membership_id/roles", organizationHandler.AssignRole)
	chamaRoutes.DELETE("/:chama_id/memberships/:membership_id/roles/:role_name", organizationHandler.RemoveRole)
	chamaRoutes.GET("/:chama_id/memberships/:membership_id/registration-fee", financeHandler.GetRegistrationFee)
	chamaRoutes.POST("/:chama_id/memberships/:membership_id/registration-fee/waive", financeHandler.WaiveRegistrationFee)
	chamaRoutes.POST("/:chama_id/memberships/:membership_id/registration-fee/pay", financeHandler.PayRegistrationFee)
	chamaRoutes.POST("/:chama_id/memberships/:membership_id/registration-fee/payment/reverse", financeHandler.ReverseRegistrationFeePayment)
	chamaRoutes.GET("/:chama_id/memberships/:membership_id/registration-fee/payments", financeHandler.ListRegistrationFeePayments)
	chamaRoutes.POST("/:chama_id/contributions", financeHandler.CreateContribution)
	chamaRoutes.GET("/:chama_id/contributions", financeHandler.ListContributions)
	chamaRoutes.POST("/:chama_id/contributions/:contribution_id/confirm", financeHandler.ConfirmContribution)
	chamaRoutes.POST("/:chama_id/contributions/:contribution_id/reverse", financeHandler.ReverseContribution)
	chamaRoutes.GET("/:chama_id/shares", financeHandler.ListChamaShares)
	chamaRoutes.GET("/:chama_id/memberships/:membership_id/shares", financeHandler.ListMembershipShares)
	chamaRoutes.GET("/:chama_id/ledger", financeHandler.ListLedgerHistory)
	chamaRoutes.GET("/:chama_id/ledger/accounts", financeHandler.ListLedgerAccounts)
	chamaRoutes.GET("/:chama_id/ledger/accounts/:account_id/entries", financeHandler.ListLedgerAccountEntries)
	chamaRoutes.GET("/:chama_id/audit-events", auditHandler.ListForChama)
	chamaRoutes.GET("/:chama_id/analytics/collections", analyticsHandler.Collections)
	chamaRoutes.POST("/:chama_id/payment-connections", paymentConnectionHandler.Create)
	chamaRoutes.GET("/:chama_id/payment-connections", paymentConnectionHandler.List)
	chamaRoutes.GET("/:chama_id/payment-connections/:connection_id", paymentConnectionHandler.Get)
	chamaRoutes.POST("/:chama_id/payment-connections/:connection_id/validate", paymentConnectionHandler.Validate)
	chamaRoutes.PATCH("/:chama_id/payment-connections/:connection_id", paymentConnectionHandler.Replace)
	chamaRoutes.POST("/:chama_id/payment-connections/:connection_id/disable", paymentConnectionHandler.Disable)
	chamaRoutes.POST("/:chama_id/payment-connections/:connection_id/register-c2b-urls", paymentConnectionHandler.RegisterC2BURLs)
	chamaRoutes.DELETE("/:chama_id/payment-connections/:connection_id", paymentConnectionHandler.Delete)
	chamaRoutes.POST("/:chama_id/loans", financeHandler.ApplyForLoan)
	chamaRoutes.GET("/:chama_id/loans", financeHandler.ListLoans)
	chamaRoutes.GET("/:chama_id/memberships/:membership_id/loans", financeHandler.ListMembershipLoans)
	chamaRoutes.POST("/:chama_id/loans/:loan_id/submit", financeHandler.SubmitLoan)
	chamaRoutes.POST("/:chama_id/loans/:loan_id/approve", financeHandler.ApproveLoan)
	chamaRoutes.POST("/:chama_id/loans/:loan_id/reject", financeHandler.RejectLoan)
	chamaRoutes.POST("/:chama_id/loans/:loan_id/cancel", financeHandler.CancelLoan)
	chamaRoutes.POST("/:chama_id/loans/:loan_id/disburse", financeHandler.DisburseLoan)
	chamaRoutes.POST("/:chama_id/loans/:loan_id/repayments", financeHandler.RecordLoanRepayment)
	chamaRoutes.GET("/:chama_id/loans/:loan_id/repayments", financeHandler.ListLoanRepayments)
	chamaRoutes.POST("/:chama_id/loans/:loan_id/repayments/:repayment_id/reverse", financeHandler.ReverseLoanRepayment)
	chamaRoutes.POST("/:chama_id/payouts", financeHandler.RequestPayout)
	chamaRoutes.GET("/:chama_id/payouts", financeHandler.ListPayouts)
	chamaRoutes.POST("/:chama_id/payouts/:payout_id/approve", financeHandler.ApprovePayout)
	chamaRoutes.POST("/:chama_id/payouts/:payout_id/reject", financeHandler.RejectPayout)
	chamaRoutes.POST("/:chama_id/payouts/:payout_id/process", financeHandler.ProcessPayout)
	chamaRoutes.POST("/:chama_id/payouts/:payout_id/complete", financeHandler.CompletePayout)
	chamaRoutes.POST("/:chama_id/payouts/:payout_id/fail", financeHandler.FailPayout)
	chamaRoutes.POST("/:chama_id/payouts/:payout_id/reverse", financeHandler.ReversePayout)

	platformRoutes := v1.Group("/platform")
	platformRoutes.Use(authHandler.RequireUser(false), platformHandler.RequireAdmin())
	platformRoutes.GET("/stats", platformHandler.Stats)
	platformRoutes.GET("/chamas", platformHandler.ListChamas)
	platformRoutes.GET("/chamas/:chama_id", platformHandler.GetChama)
	platformRoutes.PATCH("/chamas/:chama_id/status", platformHandler.UpdateChamaStatus)
	platformRoutes.GET("/users", platformHandler.SearchUsers)
	platformRoutes.POST("/users/:user_id/require-password-change", platformHandler.RequirePasswordChange)
	platformRoutes.POST("/users/:user_id/deactivate", platformHandler.DeactivateUser)
	platformRoutes.POST("/users/:user_id/reactivate", platformHandler.ReactivateUser)
	platformRoutes.GET("/admins", platformHandler.ListAdmins)
	platformRoutes.POST("/admins", platformHandler.GrantAdmin)
	platformRoutes.DELETE("/admins/:user_id", platformHandler.RevokeAdmin)

	return router
}
